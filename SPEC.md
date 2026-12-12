# murk: Specification v3.0

> Encrypted secrets manager for developers. One key unlocks everything.

This document specifies the vault file, how murk combines its cryptographic primitives, and the rules for signatures, trust, agent grants and merges. Each rules section opens with the properties that its rules keep. The properties are a summary. The rules after them are normative, and where a summary and a rule seem to differ, the rule holds.

Other facts have their own single source:

- Flags and help text: [docs/cli-reference.md](docs/cli-reference.md), generated from the CLI.
- What each command does beyond its help text: [Command behavior](https://murk.interrupted.sh/reference/commands/) (source: [docs-site/src/content/docs/reference/commands.md](docs-site/src/content/docs/reference/commands.md)).
- Environment variables: [docs/env-reference.md](docs/env-reference.md), generated from the code, and [Environment variables](https://murk.interrupted.sh/concepts/env-vars/), which also lists the variable names a vault may not set.

[Appendix A](#appendix-a-implementation-notes) has implementation notes. [Appendix B](#appendix-b-compatibility) has every rule that exists only for vaults, pins, key files or git settings written by older murk.

## Motivation

Existing secrets tools either need a server (Vault), take more setup (SOPS), share one key across the team (dotenvx), or do not support teams cleanly. murk is a minimal Rust binary that:

- Stores encrypted secrets in a single `.murk` file safe to commit to git
- Uses one key to unlock everything: a key file (`MURK_KEY_FILE`, written by `murk init` to `~/.config/murk/keys/`) is the normal way to hold it, and `MURK_KEY` is the inline option
- Integrates naturally with `direnv`
- Supports multiple users and per-identity private secrets
- Documents itself via `murk info`, which needs no key

---

## Design Philosophy

- **Header is public, values are private.** Anyone with repo access can see what keys exist and what they are for. Only authorized recipients can see values.
- **Standard primitives, murk's own format.** murk uses age for encryption and decryption, BLAKE3 for keyed integrity and signing-key derivation, and Ed25519 for signatures. It implements no custom cryptographic primitives. The vault format and the way it combines these primitives are murk-specific.
- **One binary, no runtime dependency.** Wrappable from any language via subprocess.
- **Git is the audit trail.** murk does not try to replicate what git already does.
- **Explicit over magic.** murk never silently overwrites or destroys data.

---

## Terminology

- **murk**: the shared layer. Secrets encrypted to every recipient except agent grants (the implicit `everyone` group).
- **mote**: a private secret. Encrypted to a single recipient's key. Overrides the shared value during export. On the CLI this is the `me` tier (`--group me`).
- **group**: a named subset of recipients. A secret assigned to a group is encrypted only to that group's members, so a leaked member key cannot read secrets outside that member's groups. `everyone` (every recipient except agent grants) and `me` (just you) are the two reserved, implicit groups. Named groups (e.g. `prod`) sit between them.
- **agent grant**: a freshly minted age key that can read only the secrets in its scope and never opens the meta (see [Agent grants](#agent-grants)).
- **operator key**: a recipient key that is not an agent grant.
- **trust pin**: this machine's record of which signers it trusts for a vault, and of the newest vault it accepted (see [The pin](#the-pin)).
- **mark**: the highest `generation` this machine accepted, kept per git branch and overall.
- **strict mode**: on when `MURK_STRICT` is set to anything but empty, `0`, `false`, `no` or `off` (an unrecognised value turns it on). It is a short list of checks, listed under [Environment variables](https://murk.interrupted.sh/concepts/env-vars/), not a general guarantee that no plaintext reaches disk.
- **agent context**: on when `MURK_AGENT` is set, read like `MURK_STRICT`. It forces strict mode, and `MURK_STRICT=0` cannot turn it off.

---

## Keys and identities

Your identity is your key. murk derives your public key from `MURK_KEY` or `MURK_KEY_FILE` to determine which private secrets are yours and to identify you in the recipient list. Set one, not both: when both are non-empty murk refuses to resolve a key instead of picking one, and an empty value counts as unset. A decrypting command needs an identity. Set either key variable, or rely on stored-key discovery (see [Discovery](#discovery)), which is off in strict and agent mode.

`MURK_KEY` holds a raw age private key (`AGE-SECRET-KEY-1...`). The key sits in plaintext wherever you set the variable. `MURK_KEY_FILE` names a key file. The file may hold a raw age key, an unencrypted OpenSSH private key, or an age plugin identity file with a `# Recipient: age1...` (or `# public key: age1...`) header. murk refuses a file that is a symlink or readable by group or others.

### Hardware-backed identities

When `MURK_KEY_FILE` points at an age plugin identity file, murk uses the hardware-backed key without ever seeing the raw bytes. The file format is:

```
#    Recipient: age1yubikey1qwt50d05nh5vutpdzmlg5wn80xq5negm8cn9ss4xswuaalgb5wh5ug3pcs3
AGE-PLUGIN-YUBIKEY-1Q9WFTQQVZN3FASCJ3N9WEHUMFCYMCQSA2F8YVRMMGY6N76C6DMC6A8FTMP
```

A recipient header is required. murk reads it to determine the recipient without spawning the plugin. murk accepts `# Recipient:` (written by `age-plugin-yubikey`) or `# public key:` (written by `age-keygen`), in any letter case. The `AGE-PLUGIN-<NAME>-1...` line is the opaque pointer the plugin binary understands.

murk invokes `age-plugin-<name>` (which must be on `$PATH`) whenever it encrypts to a plugin recipient and whenever it decrypts with a plugin identity. Every save encrypts the meta to every recipient except agent grants, so every writer to a vault with a plugin recipient needs the plugin installed. On decrypt the plugin may prompt the user for physical consent (touch, PIN). Plugin identities have no BIP39 recovery phrase, so `murk recover` errors on them. Back up a second hardware device as a vault recipient instead.

Setting `MURK_KEY` (the inline env var) to an `AGE-PLUGIN-...` string is rejected. Bare plugin identities do not carry the recipient pubkey, so murk cannot resolve private secrets without spawning the plugin. Use a file path via `MURK_KEY_FILE`.

### Key storage

`murk init` writes a new secret key to `~/.config/murk/keys/<vault-hash>` (chmod 600), or reuses the key already stored there, and writes a `MURK_KEY_FILE` reference to `.env` (created with mode 0600):

```
export MURK_KEY_FILE='/home/alice/.config/murk/keys/a1b2c3d4e5f6a7b8'
```

`<vault-hash>` is the first 16 hex characters of the SHA-256 of the vault's absolute path. murk does not resolve a symlinked vault file, so it never uses the key of the file it points to. On Unix the directory is hashed as given, so a symlinked vault directory keeps its own key. On Windows murk hashes the directory's real path, so every spelling of one directory names the same key.

The key never appears in the project directory. `.murk` should always be committed.

### Discovery

With neither `MURK_KEY` nor `MURK_KEY_FILE` set, murk looks up `keys/<vault-hash>` itself.

A git worktree puts the same committed vault at a different absolute path. So murk also accepts the key stored for that vault in a sibling worktree of the same repository: the main checkout first, then linked worktrees in a stable order. A fresh worktree therefore needs no key provisioning.

murk reads membership straight out of git's own worktree metadata (never a `git` subprocess) and verifies it in both directions. The vault's checkout must be one the repository records, and each sibling must resolve back to the same common directory. A `.git` entry is a file anyone can write, so an unverified claim of kinship (like a copied vault under a planted `.git` pointer) resolves to no key at all.

Discovery of any kind is off under `MURK_STRICT` and in agent context.

Discovery and the path binding guard against accidents. They do not contain a process that runs as the same OS user, which can read `~/.config/murk/keys` itself. Only OS isolation contains such a process ([THREAT_MODEL.md](THREAT_MODEL.md#agent-feature-limits), agent feature limit 3).

---

## File Format

A `.murk` file is a single JSON document. All fields are plaintext except the encrypted values, the meta blob and the per-grant `agents` blobs.

```json
{
  "version": "3.0",
  "created": "2026-02-27T00:00:00Z",
  "vault_name": ".murk",
  "repo": "https://github.com/org/repo",
  "vault_id": "0123456789abcdef0123456789abcdef",
  "generation": 12,
  "recipients": [
    "age1abc...",
    "age1xyz...",
    "age1agent..."
  ],
  "schema": {
    "DATABASE_URL": {
      "description": "postgres connection string",
      "example": "postgres://user:pass@host/db",
      "created": "2026-02-27T00:00:00Z",
      "updated": "2026-02-27T00:00:00Z",
      "rotation_interval_days": 90,
      "expires_at": "2026-09-01T23:59:59Z"
    },
    "OPENAI_KEY": {
      "description": "openai api key"
    }
  },
  "policy": {
    "agent_allow_tags": ["agents"]
  },
  "agents": {
    "age1agent...": "<base64 age ciphertext>"
  },
  "secrets": {
    "DATABASE_URL": {
      "shared": "<base64 age ciphertext>",
      "scoped": {
        "age1xyz...": "<base64 age ciphertext>"
      }
    },
    "STRIPE_KEY": {
      "shared": "",
      "grouped": {
        "prod": "<base64 age ciphertext>"
      }
    },
    "OPENAI_KEY": {
      "shared": "<base64 age ciphertext>",
      "scoped": {
        "age1agent...": "<base64 age ciphertext>"
      }
    }
  },
  "meta": "<base64 age ciphertext>",
  "sig": {
    "signer": "age1abc...",
    "v": 2,
    "sig": "base64-ed25519-signature"
  }
}
```

`agents` maps an agent grant's pubkey to that grant's own record, encrypted to that grant only, and is omitted when the vault has no grants (see [Agent grants](#agent-grants)). `sig` is the signature over the rest of the file (see [Signatures](#signatures)).

### Vault identity and counter

`vault_id` is the vault identity: 16 bytes as 32 lowercase hex characters. `murk init` mints a random one. A vault first written by murk 0.13 or older gets a derived one ([B4](#b4-vaults-from-murk-013)).

`generation` is a save counter. Every save writes `max(loaded generation, highest generation this machine accepted) + 1`. A keyed merge writes `max(ours, theirs, highest accepted) + 1`. A merge without a key keeps ours' counter. A save or keyed merge is refused when that would exceed 2^53 − 1 (see [Trust](#trust), rule 9).

Both fields are covered by the signature (signed view 2) and checked against the local trust pin on load (see [Trust](#trust)), so another vault's file and an older revision are refused. Two vaults copied from one 0.13 vault share an id, which [B4](#b4-vaults-from-murk-013) covers.

A load also refuses a `generation` more than 1,000,000 above this machine's overall mark (when that mark is above 0), or above 2^53 − 1 (see Trust, rule 9). Both fields are omitted when unset, so a vault written by older murk parses unchanged.

### Version

The `version` field is `MAJOR.MINOR` or `MAJOR.MINOR.PATCH` (decimal, no leading zeros) with major `2` or `3`. Any other version is rejected on load: one of that shape with a major above 3 (e.g. `4.0`) fails with "written by a newer murk", and anything else as an unsupported vault version. Minor bumps (e.g. `3.1`) are accepted. murk writes `3.0`.

Major 3 means the MAC (`blake3v8:`) and the signature (signed view 2) cover the header identity fields. Major 2 is the format of murk 0.13 and older ([B1](#b1-format-2x-vaults)).

### Load-time validation

A `.murk` file arrives through git and is untrusted. Every reader (the working vault, git revisions read by `diff`, and all three merge-driver inputs) checks each field against an allowlist and refuses the whole vault on the first failure, naming the field. `murk` runs the same checks before it writes a vault, so it never writes one it cannot load.

- File size: at most 64 MiB, checked before parsing.
- `version`: as above.
- `created`, the schema `created`/`updated`/`expires_at`/`revoked_at`, and the meta grant `issued_at`/`expires_at`: RFC 3339 timestamps.
- Key names in `schema`, `secrets`, and grant scopes: `[A-Za-z_][A-Za-z0-9_]*`.
- `recipients`, `scoped` keys, `agents` keys, the `sig` signer, and every pubkey in the meta: a public key that murk can encrypt to (age X25519, `ssh-ed25519`/`ssh-rsa`, or an age plugin recipient).
- `recipients`: each key once, compared by canonical spelling (lowercase for age, `type blob` for SSH). In a 3.x header a repeated key fails the load. A 2.x header may repeat a key ([B1](#b1-format-2x-vaults)). Every save writes each recipient once in its canonical spelling.
- `grouped` keys and meta group names: 1–64 characters of `[A-Za-z0-9_-]`, and not a reserved tier alias (`everyone`, `all`, `shared`, `me`, `self`, `mine`). Meta grant names: the same character rule.
- `rotation_interval_days`: at least 1.
- Ciphertexts (`shared`, `scoped`/`grouped` values, `agents` values, `meta`, signer keys, signature): standard base64 with padding. The check accepts an empty string for every one of these fields. murk writes an empty `shared` for a secret with no shared value (a group-only or private-only secret) and an empty `meta` in a skeleton. The check is syntax only. Passing it says nothing about whether a ciphertext decrypts.
- Free text (`vault_name`, `repo`, descriptions, examples, tags, `agent_allow_tags`, display names): no control characters other than tab, CR, and LF. A write is stricter:
  - Text that is new or changed must hold no control character other than tab (a line feed is allowed in descriptions only), no bidi control (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), no zero-width space (U+200B, U+2060 to U+2064) and no byte-order mark (U+FEFF).
  - The error names the field and never echoes the text.
  - Text the vault already held in the same place is exempt, so a vault that carries such text still loads and stays writable while nothing new of the kind gets in.
  - `murk verify` reports each such field as a finding, and `info`, `circle`, `circle revoke`, `init`, `trust` and `diff` escape these characters (as `\u{202e}`) when they print header text.
- Meta `mac_key`: 64 hex characters.
- `github_pins`: GitHub usernames (1–39 of `[A-Za-z0-9-]`, written lowercase and matched case-insensitively) mapped to `SHA256:` fingerprints (the SHA-256 of the decoded key blob, as `ssh-keygen -l` prints it). Older pins hash the key text instead ([B10](#b10-github-pins-written-before-014)).

The MAC value is not interpreted here, and signature bytes are only checked as base64. The integrity checks below verify both, and a failed check stops the load.

### Recipients

Public keys only, with no names or emails. Name-to-pubkey mappings live inside the encrypted meta blob where only authorized recipients can see them.

murk only writes a vault as one of its recipients. A save is refused when the saving key is not in `recipients`, because the values would be encrypted to keys the saver cannot read back. A vault with an empty `meta` and no secrets loads only for a key listed in `recipients`. Any other key gets "not a recipient". Otherwise anyone with repo write could plant such a vault listing only their own key and receive the next secret written into it.

### Schema

Key metadata stored as a map of key name to entry. Each entry has a `description` and optional `example` and `tags` fields. Schema is public and readable without decryption. Key names must be valid shell identifiers: `[A-Za-z_][A-Za-z0-9_]*`.

Entries also carry optional lifecycle metadata:

- `created` / `updated`: RFC 3339 UTC timestamps. `updated` is bumped on every value change (`add`, `edit`, `rotate`) and so doubles as the "last rotated" anchor.
- `rotation_interval_days`: soft rotation policy. `doctor` flags the key as overdue when `updated + rotation_interval_days` is in the past.
- `expires_at`: RFC 3339 UTC hard expiry for credentials with a known end-of-life (e.g. a token). `doctor` flags it as expired or expiring soon.
- `revoked_at`: RFC 3339 UTC marker set when a recipient who could read this key is revoked and rotation is deferred, or is removed from the group holding it. Its *presence* is the obligation: they can still decrypt the live value from git history until it changes. `doctor` flags it until then. A write that replaces the shared or group value (`add`, `rotate`, `import`) clears it. Writing a personal override (`--group me`) does not, since that leaves the exposed value in place. Omitted when there is no pending rotation.

`murk describe` sets the rotation and expiry fields. `revoked_at` is managed automatically by `circle revoke`, `group rm --member`, and `agent revoke` / `agent grant --renew`. All lifecycle fields are covered by the integrity MAC (see [Integrity](#integrity)), so an edit that weakens rotation policy or clears a pending-rotation flag is caught by any command that loads the vault with a key. A command that reads the header without a key shows these fields unchecked and says so (see [Header reads](#header-reads)).

### Policy

Optional agent access policy, in the plaintext header so it is readable without a key and at the same trust level as the recipient list. It is **not** access control: every recipient can read every shared secret by design, and an insider can use age directly or an old murk binary. Its value is constraining what the murk binary exposes to *agents*, enforced at the agent entry points (`agent exec`, `agent grant`).

- `agent_allow_tags`: in agent mode, a secret may be injected or granted only if its schema carries at least one of these tags. Once a policy is set it is default-deny: an untagged or wrong-tagged key is refused with a clear error. There is no override: the operator edits the policy. An empty list locks agents out entirely.

`MURK_SELF_SCOPE` holds your own key to the policy, as if you were an agent. `MURK_AGENT` implies it. It does nothing on a vault with no policy.

The policy is covered by the integrity MAC (see [Integrity](#integrity)), so a keyed load catches a policy that was stripped or weakened. The field is omitted entirely when no policy is set, keeping policy-free vaults in the same layout as pre-policy murk. `murk policy show` reads the header without a key and labels what it prints unverified (see [Header reads](#header-reads)).

### Secrets

Each secret has these fields:

- `shared`: age ciphertext encrypted to every recipient except agent grants (the `everyone` group).
- `scoped` (optional): a map of recipient pubkey to age ciphertext encrypted to only that recipient (the **private** / `me` tier). The on-disk field is named `scoped` for compatibility with vaults written before the tier was renamed.
- `grouped` (optional): a map of group name to age ciphertext encrypted to that group's current members.

A secret has at most one base tier: shared (`everyone`), or a single named group (in which case `shared` is empty and `grouped` holds one entry). It can instead have only private (`me`) values, with an empty `shared` and no `grouped` entry. The `me` tier is a per-identity override layered on top of any base value. Group *names* are plaintext, like key names, and group *membership* lives in the encrypted meta. age determines readability: a non-member simply cannot decrypt a `grouped` ciphertext.

During `murk export` / `get`, resolution is: a personal private (`me`) override first, then a named-group value the current identity can read, then the shared value.

All age ciphertext is base64-encoded (standard alphabet, with padding).

### Meta

The `meta` field is a single age blob encrypted to every recipient except agent grants. A grant reads its own record in `agents` instead (see [Agent grants](#agent-grants)). It contains:

```json
{
  "recipients": {
    "age1abc...": "mickey@example.com",
    "age1xyz...": "alice@example.com",
    "age1agent...": "agent:codex"
  },
  "mac": "blake3v8:abc123...",
  "mac_key": "0a1b2c3d...",
  "signers": {
    "age1abc...": "base64-ed25519-verifying-key"
  },
  "groups": {
    "prod": ["age1abc...", "age1xyz..."]
  },
  "grants": {
    "codex": {
      "pubkey": "age1agent...",
      "scope": ["OPENAI_KEY"],
      "issued_at": "2026-06-16T00:00:00Z",
      "expires_at": "2026-06-16T02:00:00Z",
      "issuer": "age1abc...",
      "anchors": ["age1abc..."]
    }
  },
  "github_pins": {
    "octocat": ["SHA256:abc..."]
  }
}
```

`recipients` maps public keys to display names. This is the only place names are stored.

`mac` is a keyed integrity hash over the vault's encrypted content (see [Integrity](#integrity)).

`mac_key` is a hex-encoded 32-byte random key used for BLAKE3 keyed hashing. murk generates a fresh one on every save.

`signers` is the signer registry. It maps a recipient pubkey to the base64 Ed25519 verifying key that recipient's age key signs with, recorded when that recipient signs. ssh-ed25519 keys are never listed, because the recipient string is the verifying key. Each save writes the entries this machine has pinned (or, when no pin file exists, the loaded vault's) for current recipients, plus the writer's own, so the registry stays across writes by a key that cannot sign. The vault's author writes it, so loaders believe an entry only as described in [Registry entries](#registry-entries). It is omitted when empty.

`groups` maps a group name to its member pubkeys (a subset of `recipients`). Stored here, not in the plaintext header, so org structure (who is in which group) does not leak. Members are covered by the MAC. The field is omitted entirely when the vault has no named groups, keeping group-free vaults in the same layout as pre-groups murk.

`grants` maps an agent grant name to its metadata: the agent's ephemeral `pubkey` (also a `recipients` entry), the `scope` of keys it may read, `issued_at`/`expires_at` timestamps, the `issuer` pubkey, and `anchors`. `anchors` are the trusted signers written into the grant's key file at mint (canonical keys, empty for a grant minted before they were recorded). `anchors` is covered by the signature, not the MAC.

The agent is excluded from the `everyone` layer and from the meta. Its access is the set of `scoped` ciphertexts encrypted to its pubkey, one per scope key, plus its own record in `agents`. `grants` is stored here (not in the header), so the grant's name, timestamps, issuer and recorded scope list stay out of the plaintext. The MAC covers it, so TTL/scope/issuer cannot be altered undetected. The agent's pubkey is still a plaintext `recipients` entry, and its `scoped` ciphertexts show which secrets it can read. The field is omitted entirely when the vault has no grants.

The `expires_at` TTL is enforced by the murk binary at read time, though not cryptographically (see THREAT_MODEL.md). An expired grant, or one with no or an unreadable `expires_at`, fails closed. The next save removes an expired grant (record, recipient and scoped copies) and marks its keys as owed a rotation.

`github_pins` maps a GitHub username to the SHA-256 fingerprints of the keys that `circle authorize github:USER` fetched. On the next authorize for that user, murk compares them and stops if the set changed (unless you pass `--force`). The signature covers `github_pins`, and the MAC does not. The field is omitted when empty.

`revoked_grants` maps a canonical grant key to its revocation ids: each id is 16 random bytes as 32 lowercase hex characters. It records that the key was an agent grant in this vault and its grant record left. The signature covers it (through the meta ciphertext), and the MAC does not, so the MAC prefix stays `blake3v8:`. murk 0.15.2 and earlier parse the meta without it and drop it on their next save. The field is omitted when empty. Rule 10 under [Trust](#trust) says how loads use it. Writes follow these rules:

- **Events.** A write gives a key a new id when (1) a save drops its grant record (`agent revoke`, the pruning of an expired grant, the old key of `agent grant --renew`), (2) a clean keyed merge drops a grant record that ours or theirs held, or (3) a save on branch B holds no grant record for a key that this machine saw live on B (`grants_live_on`), and the commit checked out and the sighting's commit are related by ancestry in either direction. Event 3 then removes that sighting. A sighting of `""`, or no commit checked out, counts as related. A git failure counts as not related.
- **The id rule.** An event mints an id for a key only when no input of the write already holds an id for that key that this machine has not re-admitted. The inputs are the parent's set (both sides' sets for a merge) and the sidecar's `revoked_grants_seen`.
- **Union.** Every save, re-sign and keyed merge writes the union of the parent's set (both sides' for a merge), `revoked_grants_seen` and the new ids, less the ids in `readmitted_grants`. A key left with no ids is left out. A two-way merge writes the union too, and signs its result when the merge has no conflict.
- **Growth.** Nothing prunes the set or `revoked_grants_seen`. Each revoked grant, expired grant and `--renew` adds an entry that every later revision of the vault and the sidecar carries, so routine grant churn makes the vault grow without bound. Only `murk trust --re-add` takes ids out.

A grant record whose `pubkey` is the key that opened the meta was written by a meta writer: grants never open the meta. When that key is an operator key the trust rules know (rule 5 under [Trust](#trust)), the vault is refused as tampering. Otherwise the record is ignored on load and dropped by the next save, and it never makes that key a grant.

### Integrity

The MAC is a BLAKE3 keyed hash covering, in order:

1. **Key names**: iterated in sorted order, each followed by `\x00`
2. **Per-key encrypted values**: for each key (sorted):
   - The shared ciphertext, followed by `\x00`
   - For each scoped entry (sorted by pubkey): the pubkey followed by `\x01`, the scoped ciphertext followed by `\x00`
   - (v6 and later) For each grouped entry (sorted by group name): `\x03`, the group name followed by `\x00`, the grouped ciphertext followed by `\x00`
3. **Recipient pubkeys**: sorted, each followed by `\x00`
4. **Schema**: for each key (sorted): `\x02`, then the key name, description, and example (empty if unset) each followed by `\x00`, then each tag, in the order stored in the vault, followed by `\x00`, then the lifecycle fields `created`, `updated`, `rotation_interval_days` (decimal text), and `expires_at`, each emitted as its bytes (empty if unset) followed by `\x00`
5. **Group definitions** (v6 and later): for each group (sorted by name): `\x04`, the group name followed by `\x00`, then each member pubkey (sorted) prefixed by `\x05`
6. **Grant definitions** (v7 and later): for each grant (sorted by name): `\x06`, then the grant name, agent pubkey, `issued_at`, `expires_at`, and issuer each followed by `\x00`, then each scope key (sorted) prefixed by `\x07`
7. **Policy** (v8 and later, only when a policy is set): `\x08` opens the policy block, then each agent allow-tag (sorted) is length-prefixed (8-byte big-endian length + bytes) so tag contents cannot forge a boundary
8. **Revoked-at markers** (v9 and later): for each schema entry with `revoked_at` set (sorted by key name): `\x09`, the key name followed by `\x00`, the marker timestamp followed by `\x00`. Absent markers emit nothing, so setting then clearing one hashes identically to never setting it.
9. **Header identity** (v10 only): `\x0A`, then `vault_name`, `repo`, `created`, and `vault_id` (empty if unset), each as an 8-byte big-endian length followed by its bytes, then `generation` as an 8-byte big-endian integer (`0` if unset)
10. **Agent blobs** (v10 only): for each `agents` entry (sorted by pubkey): `\x0B`, then the pubkey and the ciphertext, each as an 8-byte big-endian length followed by its bytes

murk writes v10, prefixed `blake3v8:`, on every keyed save, so every vault upgrades on its next write. It writes no other prefix. The digest is stored as the `mac` field in meta, and the 32-byte BLAKE3 key as `mac_key` in the same encrypted meta blob.

On load, murk verifies the MAC. It accepts `blake3v8:` and, for vaults written before 3.0, the older prefixes in [B2](#b2-mac-prefixes-before-v10). A vault is rejected under an older prefix that does not cover what it carries. This stops an attacker from stripping coverage (for example, clearing a pending-rotation flag) by downgrading the MAC. The minimum prefix is:

- v6 or later for groups,
- v7 or later for grants,
- v8 or later for a policy,
- v9 or later for a revoked-at marker, and
- v10 for a 3.x `version`, a `vault_id`, a non-zero `generation`, or an `agents` entry.

A `blake3vN:` prefix newer than `blake3v8:` fails the load with "written by a newer murk" rather than as tampering.

Because both the MAC and its key live inside the encrypted meta blob, only authorized recipients can compute or verify the hash. This makes the MAC a keyed integrity check for recipients and a tamper/corruption detector. It is **not** a defense against a deliberate attacker with write access to the repo. age encryption needs only the recipients' *public* keys (which are in the plaintext header), so a repo-writer can mint a fresh `mac_key`, recompute a valid MAC over tampered content, and re-encrypt the meta blob. Authorship integrity is provided by the signature, not the MAC.

---

## Signatures

murk signs the vault with an Ed25519 key so that a change by someone without a recipient's private key is detectable. The MAC cannot provide this property, since anyone can recompute it. Whether the signer is someone *this machine trusts* is a separate check (see [Trust](#trust)).

### What must hold

- A change to any field of the signed view (every field the vault parses into except `sig`), by someone who holds no recipient's signing key, makes a signed-view-2 signature fail ([B3](#b3-signed-view-1) covers view 1). murk rebuilds the message from the parsed vault, so what the parser drops (unknown fields, whitespace, key order in the file) is not covered.
- A valid signature proves only that the holder of a recipient's signing key signed. It never decides trust by itself.
- Every verifying key passes one check wherever it enters murk, so a weak or second spelling of a key never verifies anything.
- A signature counts only in its own place in the file, and a newer signature format is reported as a newer murk, not accepted.
- An agent grant never signs a vault that loads.

### Signing keys

Two signing-capable key types, both plain Ed25519 (RFC 8032, `ed25519-dalek`):

- **age**: an Ed25519 key derived from the raw 32-byte X25519 secret with `blake3::derive_key("murk.vault.signing.ed25519.v1", age_key_bytes)`, as in murk 0.13. The BIP39 phrase recovers it. Its verifying key cannot be computed from the `age1…` recipient, so the signer records it in the meta's `signers` registry on every save.
- **ssh-ed25519**: the SSH key is itself an Ed25519 signing key, parsed from the OpenSSH private key. Its verifying key is the one embedded in the `ssh-ed25519 …` recipient string.

`ssh-rsa` and plugin/hardware identities cannot sign, so their saves are written unsigned. Rule 1 under [Trust](#trust) says when such a vault loads, and what it may not change without `murk trust`.

### Verifying keys

Every Ed25519 verifying key passes one check wherever it enters murk:

- a `signers` registry entry in the meta,
- the pin's `signers` and its ssh-ed25519 `trusted` and `ever_trusted` keys,
- a `MURK_TRUSTED_SIGNERS` entry,
- a grant key file's anchor line, and
- the key in an `ssh-ed25519 …` signer string.

The check refuses three kinds of key: 32 bytes that are not a curve point, a non-canonical encoding of a point (a second spelling of one key), and a weak (small-order) key, under which a signature can be forged for any message without a secret. An honestly generated key is never any of these. Signatures are checked with ed25519-dalek's `verify_strict`, which also refuses a signature whose `R` is a small-order point.

A refused key has these effects, by where it turns up:

- A vault whose registry carries one fails the load as tampering, before any trust decision, so nothing from it is pinned. The error reads:

  ```
  vault meta is invalid (meta.signers[…]: …) — vault may have been tampered with
  ```

- A signature by an ssh-ed25519 signer whose key is refused does not verify, which fails the load as tampering too.
- A pin holding one ignores that key (its `signers` entry, or the ssh-ed25519 key in `trusted`/`ever_trusted`) with a warning naming the pin file, and the next pin write leaves it out.
- In `MURK_TRUSTED_SIGNERS` or an anchor it is an error naming the variable or the grant key file.

### Signed message

murk writes signed view 2: the domain tag `murk.vault.sig.v2\n` followed by the JSON serialization of the parsed vault with the top-level `sig` field omitted, fields in the order murk writes them (`src/signature.rs`, `signing_message_v2`). That covers every header field (`version`, `created`, `vault_name`, `repo`, `vault_id`, `generation`, `recipients` in stored order, `schema`, `policy`), the `agents` and `secrets` ciphertexts, and the `meta` ciphertext. Because the meta ciphertext is covered, the decrypted meta (MAC, names, `signers`, groups, grants, pins) is authentic too, and the message is rebuilt from the file alone. The signature is computed after the meta is encrypted and stored in the top-level `sig` (`signer`, `v` = `2`, base64 `sig`).

Vaults written before 3.0 carry signed view 1 inside the meta instead ([B3](#b3-signed-view-1)).

### Verification on load

On load, murk accepts a view-2 signature only in the top-level `sig` and a view-1 signature only in the meta. Anything else (both present, a view in the wrong place) fails the load as tampering. A view newer than 2 fails with "written by a newer murk".

Then the `signer` must be a current recipient (compared by canonical spelling: lowercase for age, `type blob` for SSH). The signature must verify strictly (`verify_strict`, see [Verifying keys](#verifying-keys)) under the signer's verifying key: the `ssh-ed25519 …` recipient string for SSH signers, the `signers` registry entry for age signers. A present-but-invalid signature fails the load as tampering, and so does a signature by an agent-grant key (grants are read-only). A valid signature only proves the registry entry's owner signed. Whether that key is really the recipient's is the trust check's job (rule 4 under [Trust](#trust)). murk only signs as a current recipient, so it never writes a self-invalidating signature.

`murk verify --signature-only` checks the view-2 signature without a key, against `MURK_TRUSTED_SIGNERS` only, as a grant load does. It checks only these things: the file parses as a vault, the variable is set and valid, the vault has a top-level view-2 signature, the signer is in the variable, and the signature verifies under the verifying key that the variable gives for that signer. These are rules 1, 3 and 4 under [Trust](#trust), with the variable as the only anchor. It accepts a vault when a trusted signer signed its parsed content. It does not compare the file's bytes: murk rebuilds the signed message from the parsed vault, so whitespace, fields murk does not read and repeated map keys do not change it.

It reads no key, no trust pin and no sidecar, and it decrypts nothing. So it does not check the MAC, grant expiry or the last commit's signature, and it skips trust rules 2 and 5 to 10: the stripped-signature check, the grant rules, vault identity, one file for each vault id, rollback, groups, removals, the counter bounds and revoked agent grants. It also ignores `MURK_EXPECTED_VAULT`, including a value that is set but empty or does not parse. [Command behavior](https://murk.interrupted.sh/reference/commands/#murk-verify) states what it checks and what it cannot.

---

## Trust

A valid signature proves that some key listed as a recipient signed the vault, and the vault chooses its own recipients. Acceptance is therefore anchored in state the repository cannot write: the local **trust pin** or the `MURK_TRUSTED_SIGNERS` environment variable.

### What must hold

- No value is decrypted for a caller from a vault this machine has not accepted, and no write re-signs content this machine has not accepted. The one exception is `murk diff`, the review step before `murk trust`: it decrypts the working vault even when this machine has not accepted it, and a revision as [Historical revisions](#historical-revisions) allows, and it warns on stderr when it does.
- Only state outside the repository decides which signers count: the pin, `MURK_TRUSTED_SIGNERS`, or a grant's key file. This state must reach murk through a channel that someone with repo write cannot edit: a protected CI variable or the user's own shell. A value in a workflow file in the repository, in `.envrc` or in a `.env` that a dotenv loader reads is repository content, not an anchor. murk cannot tell where a variable came from, so this rule is the user's to keep.
- Reading a vault never adds trust unless the vault is newer than everything this machine accepted, on a branch it accepted before (or outside git). `murk trust`, `murk init` and this machine's own saves are the other ways trust grows.
- On a branch this machine accepted, an older vault and a different vault at the same counter are refused until a person accepts them with `murk trust`.
- A signer's pinned signing key never changes. A key bound to a name on someone else's word stops counting when that someone is removed.
- An agent grant key is never a trusted signer, and an operator key is never recorded as a grant.
- A change to a group's membership is signed by a member of that group, except removing a member who left the vault. A group deleted from an accepted vault is created again only by one of its former members, while one of them is still a recipient.
- A grouped value is written only by its group's members: each change to a group's value that a member's machine accepts comes from a vault, or a merge side, signed by a member of that group as this machine records it. Removing a value of a group with no member who is a recipient is exempt. A recipient's personal value of a key that also holds a group value is written only by that recipient.
- A keyed merge result changes a group only as ours or theirs, signed by a member of the group and numbered after this machine's last change to that group, holds the change.
- A key removed from the vault stays removed on this machine: its later signatures are refused everywhere, and a vault that still lists it is refused where the removal applies, at any generation. Only this machine's own save that adds the key, `murk trust --re-add` here, or the acceptance of another vault at this path clears the record. No load and no merge does.
- On a machine that saw the revocation, a key that was an agent grant in a vault is never accepted as a reader of that vault again after its grant record leaves, unless `murk trust --re-add` on that machine re-admits the revocations it showed.
- An unsigned vault never widens what this machine encrypts to: every recipient, grant and group membership it carries must be one this machine accepted.
- Two vault files with one vault id in one checkout are never both accepted on this machine.
- murk never writes a vault that every machine would refuse.
- A save, a keyed merge and a re-sign publish a vault only if their checks passed against the pin and its sidecar as they are when the file is published, and only over the vault file bytes they read at the start.
- Trust that comes from `MURK_TRUSTED_SIGNERS` never outlives the variable.

### Where the rules apply

`load_vault` (`src/load.rs`, rules in `src/trust.rs`) applies these rules on every keyed load by a key that opens the meta, before any value is decrypted for the caller. This holds for the CLI, the MCP server and the Python/Node bindings alike, and for write commands too, so a write never re-signs untrusted content. An agent grant's load is anchored in its key file instead (see [Agent grants](#agent-grants)).

A vault without both `vault_id` and `generation` (written by murk 0.13 or older) has no counter. The rules below apply to it with the changes in [B4](#b4-vaults-from-murk-013).

### Rules

1. **Unsigned.** Refused when the loading key can sign (age, ssh-ed25519), or when `MURK_TRUSTED_SIGNERS` is set. For a key that cannot sign (ssh-rsa, hardware/plugin keys), it is refused until this machine holds a trust decision for the vault (an accepted load, `murk trust`, `murk init` or an own save). With one, the vault loads with a warning: such a team relies on signed git commits. Rules 2, 6, 8, 9 and 10 still apply to it. It may not widen what this machine encrypts to: a recipient, an agent grant or a group membership that the pin does not hold is refused until `murk trust` accepts it. A save by such a key refuses to write a vault that lists a recipient this machine has not accepted.
2. **Stripped.** A vault this machine accepted signed that is now unsigned is refused, for every key.
3. **Trusted signer.** The signer must be in `MURK_TRUSTED_SIGNERS` when that is set (it replaces the pin's set), otherwise in the pin's `trusted` set: the non-grant recipients of the last vault accepted here. With neither, the vault is refused until `murk trust`.
4. **Signing key.** For an age signer, the registry key the signature verified under must be the one pinned for that signer (pin `signers`), or the one `MURK_TRUSTED_SIGNERS` gives for it. A trusted signer with no pinned key yet (a newly authorized teammate's first signed write) is refused until `murk trust` confirms the key: trust on first use. A different key for a signer whose key is pinned is refused outright, and `murk trust` will not accept it. This holds whether or not the signer is still trusted: a removed member's key stays pinned, so a vault signed as them under another key is refused as a forgery before rules 3 and 8, and `murk trust --re-add` does not accept it either. An age key's verifying key is derived from its secret, so a second one for the same recipient is a forgery. ssh-ed25519 signers need no pinned key.
5. **Grants.**
   - A signer that is an agent grant in the vault, or was ever seen here as one, is refused. So is a former grant key listed as a recipient without its grant.
   - A vault whose grant record names an operator key is refused as tampering, and `murk trust` will not accept it. Grants get freshly minted keys, and recording it would mark that teammate as a grant on this machine. A key counts as an operator key for this rule when it is any of these:
     - a signer this machine trusts or ever trusted,
     - a signer named in `MURK_TRUSTED_SIGNERS` or a grant's key-file anchor,
     - a key with a signer-registry entry (grants never sign), or
     - the loading key when it is an ssh or plugin identity (murk mints grant keys as age keys).
   - A key the pin trusts as a signer is never recorded as a grant and stays a trusted signer. A pinned grant entry never overrides signer trust.
6. **Identity and rollback.**
   - **Identity.** `vault_id` must match the pinned one.
   - **One file for each vault id.** In a git checkout, a vault is refused when another git-tracked vault file (`.murk`, `.murk.*`, `*.murk`) carries its `vault_id`, unless the pin already records that id at this path (then murk warns). It is also refused when the sidecar of another path in the same repository records the id while that path is a tracked vault file, and when `murk trust --shares-identity-with` retired this path (see [The sidecar](#the-sidecar)). `murk trust` does not accept this refusal. `murk trust --vault P --shares-identity-with OTHER` chooses P, only when both files and both paths' trust records are 3.x: when either file is a 4.0 vault, or either path's trust records (a 4.0 trust file, or a pin with the 4.0 marker) name the id as 4.0, the collision is refused outright on every path, with no override ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 6). Outside git, and for a vault with no id, this rule does not apply. **Limit:** murk compares only tracked files with these names. A vault file with another name (for example `prod.vault`) and a byte copy of it (`staging.vault`) both load, each with its own pin, and murk does not warn.
   - **Expected vault.** When `MURK_EXPECTED_VAULT` is set, `vault_id` must equal its id and `generation` must not be below its minimum (see [Trusted-signer entries](#trusted-signer-entries), CI). `murk trust` does not accept this refusal.
   - **Rollback.** `generation` must not be below the highest accepted on the git branch the vault is checked out on. A branch never seen here and a detached HEAD have no mark. Outside a git checkout, the single highest mark applies. The counter orders revisions, but it does not record where they came from. A genuine revision from a stale fork, signed by a trusted signer and numbered above the mark, passes this rule ([THREAT_MODEL.md](THREAT_MODEL.md#vault-signatures), what it does not prevent, item 10).
   - **History.** A load on a branch never accepted here, or on a detached HEAD, is history and never adds trust (see [Current and history loads](#current-and-history-loads)).
   - **Marks are per branch.** Every worktree of a repository shares one pin, but the marks are per branch. One worktree's save gives only its own branch a mark. A load never gives a branch its first mark, and a merge (git or the driver) does not either. So after a change is merged into a branch, that branch has no mark on this machine until this machine saves there (any write counts, not only a merge result).
   - **Branch names.** Where git's `core.ignorecase` is true, murk maps a branch name that HEAD spells in another case (`git checkout Main` for `main`) to the branch as stored, so its marks apply. In a repository on git's reftable ref backend, HEAD on disk is a stub, so murk asks git (`git symbolic-ref`) for the current branch, and per-branch marks work the same.
7. **Groups.** A change to a group's membership must be signed by a member of that group as pinned (a new group by one of its members). Removing a member who left the vault entirely is exempt, because `circle revoke` does that for any recipient. The sidecar keeps the members of each group that an accepted vault deleted (`deleted_groups`). A vault that creates such a group again is judged as a change from those members: only one of them may create it, unless none of them is still a recipient. A signature counts as a member's only under a key that counts for them (see [Registry entries](#registry-entries)).
   - **Membership changes this machine accepted.** With a prior trust decision, each member who joins or leaves a group in a vault this machine accepts as current (a current load, `murk trust`, an own save) is recorded in `group_members_seen`, with the vault's generation and the branch. A keyed merge result that puts a member back into a group this machine accepted them leaving (a removal, or the group's deletion), where ours has them out, is a conflict, whoever signed the sides: whoever writes the commits chooses a merge's common ancestor. Where ours still lists them (a branch cut before the removal), keeping them is that branch's own state. The conflict names the recovery: merge the branch that removed them into the other branch first. A save on that branch (or outside git) that only carries such a re-add from the file it replaces is refused. On any branch, a save that writes a value of G (adds one, or gives one a new ciphertext, a rotation or a re-encryption included) while the saved vault and the file it replaces both list such a member is refused too: they would read it. Both refusals name only steps that work, since the file already lists the member: `murk group rm G --member M` to keep them out, or `murk group rm` then `murk group add G --member M` to re-add them on purpose, then the change again; the second also offers merging the branch that removed them first. Only a machine that holds the removal record refuses these writes. The check compares ciphertexts, so it also refuses a re-encryption that leaves the value unchanged, such as a change of recipients (`murk circle revoke` or `murk circle authorize`) on a branch cut before the member left the group: the listed member already reads those values, so the refusal protects nothing there. Recovery: make that change on the branch that removed the member (main, say), or merge that branch in first; the refusal says so for a change of recipients. The deliberate path is a member's own save that makes the change: from the branch's latest vault, `murk group add G --member M`. A join this machine accepts is recorded too, and clears the removal. Other machines accept that vault on load, because its signer is a member, and record the change. A merge that brings it to a machine that has not loaded it is a conflict until that machine loads the branch (when that load is current) or runs `murk trust` there. Another branch, such as one cut before the change, holds the older state as its own, and a save there is not refused.
   - **Group values.** A load judges the values of each group the loading key is a member of as pinned, and the loading key's own personal value of each key that also holds a group value. It compares them with the **value record** (`group_values` in the sidecar): digests of the group values, and of the recording key's own personal values, of the vault accepted at the mark of the branch checked out, or else at the overall mark (`""`). A value changed when its digest differs, or when it appears or disappears. Nothing is decrypted for this. A changed group value is accepted only when one of these holds:
     - (a) the vault's v2 signer is a member of the group as pinned;
     - (b) the value is removed, and the group has no member who is a recipient.

     A changed personal value is accepted only when the vault's signer is its owner; its removal needs nothing, because the group value applies. Only signed data decides: a vault's contents, its signer and its counter. Git history is not read, because nothing signs the commit graph or a vault's predecessor. Unsigned vaults get no group value integrity. The refusal names every changed key (key names only, never a value) and gives one command: review it with `murk diff`, then run `murk trust --vault V`. With a key that can sign, `murk trust` accepts the values and then signs the vault with that key; commit the re-signed file, and every member's machine loads it. With a key that cannot sign, it accepts them on this machine only, and says so: the group's other members load them once a member whose key can sign does the same.
   - **Replaced values.** Each entry of the value record also keeps, per slot, the digests it replaced (`retired`, and `retired_me` for personal values): at most 256 per slot, the oldest dropped first. A value past that bound is judged as any other change again. A load and a save judged against the entry of the branch checked out (or, outside git, the overall one) are refused when a slot holds one of them, whoever signed the vault; for them, a branch with no entry of its own (one cut before a rotation, say) and a detached HEAD are judged by (a) and (b) only, because what the overall entry replaced may be that branch's own state. A keyed merge result is a conflict when a slot holds a digest that the branch's own entry or the overall entry replaced, unless ours holds that same state (ours is the checkout's own, already accepted). So a merge on a topic branch just cut from main, or at a detached HEAD, refuses a value replaced on main, and a branch cut before a rotation still merges its own value. Encryption is randomised, so an honest write never reproduces an old ciphertext. `murk trust` accepts such a value after review, and it leaves the set. The set holds only what this machine recorded: a fresh clone, a machine that upgraded after a rotation, or a pin recreated after loss has no replaced digests for the rotations before it.
   - **Own saves.** An own save records the saved vault whole into the entry of the branch it saves on (that branch's own state), and into the overall entry only the slots it changed against the file it replaced. So a save on a stale branch does not make its older values this machine's latest. When the saving key cannot read the groups of the file it replaces, the save keeps the pinned groups and their `groups_changed_at` entries, and adds only a group this machine has no record of.
   - **The cost.** A vault a non-member signed on top of a member's change to a group value is refused by a member's machine that has not yet accepted the change: for example, a recipient outside the group saves after a member's rotation, and a member pulls both at once. It is refused once per such change on each such machine. The same holds for the loading key's own personal values: a save on its second machine, then a non-member's save on top. Recovery: a member reviews the change with `murk diff` and runs `murk trust --vault V`, which, with a key that can sign, signs the vault; once the re-signed file is committed, it loads on every member's machine. A keyed merge of such a branch is a conflict with the same recovery, run on that branch. Rule 7's membership check has the same shape.
   - **Saves.** A save writes a group's value only when the saver is a member of the group as loaded (or of a group the save creates). Removing a value of a group with no member who is a recipient is exempt. A save writes another recipient's personal value of a key that also holds a group value only to remove it. An agent grant's copy of a value is not a personal value. Otherwise nothing is written: "KEY is held by group G, which you are not a member of — only a member can change it", or "the personal value of KEY for R can be changed only by them".
8. **Removal.** When this machine accepts a vault that removes a key from the trusted signers, the pin records the key in `removed` with that vault's generation, the branch the removal was made or accepted on in `removed_on`, and a commit in `removed_at_commit`.
   - **Recorded commit.** For a removal this machine makes (its own save), the commit is the one checked out when it saves, whether or not the removal is committed yet. Every commit at or before it existed before the removal. For a removal it accepts from another signer, the commit is the one checked out only when the vault file is exactly as committed there. Otherwise no commit is recorded.
   - **A vault the key signed.** From then on a vault signed by the key is refused on every branch, on a detached HEAD and outside git, in `MURK_TRUSTED_SIGNERS` mode too. There is one exception. It covers a vault the key signed, checked out on a branch the removal has not reached, at the recorded commit or an ancestor of it, with the vault file exactly as committed there. Its `generation` must also be at or below the one the key was removed at. Both the commit condition and the generation condition are needed.
   - **The generation bound.** A machine that learns of a removal late records a commit whose history may already contain vaults the key signed after the removal. The generation bound refuses those whenever they are numbered above the removal. A vault signed by the key above that generation is refused on every branch.
   - **An exempt vault.** A vault that passes the exception is treated as the key's own history from before the removal. It loads like any other, and it never makes the key trusted again. Because it is at or below the removal, a save over it that keeps the key is refused on a branch this machine never accepted (see below), so there it is read-only.
   - **No other vault is covered.** A vault at any other commit is not covered, even one in the history of a branch the removal reached (after a merge, rebase or squash of that branch). The exception fails closed. With no recorded commit (the removal was made or accepted outside git, accepted from an uncommitted vault file, or recorded by an older murk), or one git no longer has, there is none. This exception never infers the commit from branch tips.
   - **Dropping the removal.** No vault drops the recorded removal except as described below.
   - **Listing rule.** A vault that lists the key is refused, at any generation, wherever the history contains the removal. At or below the generation of the removal it is refused as rolled back. Above it, the refusal says that the revision may re-add the key on purpose or be a stale fork, and names `murk trust --re-add`. The places are:
     - on the branch it was made or accepted on,
     - on any branch where this machine later accepts a vault at or after the removal that no longer lists the key (the removal was merged or pulled there),
     - on a branch this machine accepted before, whose git history holds the removal. So a removal merged into main through a pull request applies on main before this machine loads main's merge, and a vault committed on main after it that still lists the key is refused. That holds whichever way the pull request merged — fast-forward, merge commit, squash merge or rebase merge — whether the topic branch was kept, deleted, renamed or moved on since, whether the merged change also changes values or other recipients, whether the drop reaches the branch only through a second parent (a branch that merged main with `-s ours` or kept its own vault in the merge, then fast-forwarded onto it), for a removal this machine saved on a detached HEAD, and for a removal a teammate's machine accepted on its own branch (at a merge or squash commit main never holds). murk asks git only with `merge-base --is-ancestor`, `rev-parse` of a branch tip, `rev-list` of the vault file, `rev-list --no-walk --parents` for the commits it lists, `rev-parse --git-path shallow`, `config --get-regexp` for a promisor remote, `cat-file -e` of the recorded commit, and one `cat-file --batch-check` and one `cat-file --batch` for the vault files (and, where a vault file is reported missing, the trees on its path); lazy fetches and credential prompts are switched off, so a missing object is never downloaded. The history holds the removal when one of these holds, tried in order:
       - the recorded commit is the commit checked out or an ancestor of it, and the vault at the recorded commit does not list the key (a removal accepted from another signer's committed vault);
       - for a removal this machine made with its own save, the recorded commit is the parent that still lists the key, so murk tries the tips of the local branches the removal is recorded on: such a tip must be the commit checked out or an ancestor of it, have the recorded commit as an ancestor, and hold a vault that does not list the key;
       - by content: HEAD's history holds a commit whose vault does not list the key (or has no vault file) while the vault of one of its parents does. Every path of the history counts, not only first parents. Only the key's presence in the recipient list counts, not what else the commit changes. The walk (`git rev-list --full-history <bound>..HEAD -- <vault>`, so every commit that changes the vault file, reachable from HEAD and not from the bound) starts above a bound that still lists the key: the recorded commit when its vault lists the key (an own save), else the newest revision on the recorded commit's own first-parent path that lists it (an accepted removal); a drop already in the bound's history, such as an earlier removal undone before this one, does not count. It reads at most 10000 revisions, and no vault revision over 8 MiB (the size git reports before the body is read). Recipients are read without checking signatures: this only ever applies to a key this machine already recorded as removed, so it cannot lock anyone new out. A revision that adds the key on a branch that never listed it is not a removal. A later re-add on that branch by another machine is still refused here until this machine's own `circle authorize` or `murk trust --re-add`.
       - **Unknown history refuses.** Where git cannot decide, murk refuses a vault that lists the key, as if the history held the removal, and the refusal names the cause and the way out that fits it:
         - more than 10000 revisions to read: fetching cannot help; review, then `murk trust --re-add KEY` or `murk circle authorize KEY`;
         - a shallow clone whose boundary lies between HEAD and the bound (or before the first revision on the recorded commit's path that lists the key): `git fetch --unshallow`, then try again. A shallow clone whose fetched history holds the whole walk is decided normally;
         - a partial clone (a promisor remote, `remote.<name>.promisor` or `extensions.partialClone`) missing a vault object the walk needs: `git fetch --refetch --no-filter <remote>`, then `git config --unset remote.<name>.promisor` and `git config --unset remote.<name>.partialclonefilter`, then try again. A vault object it does have is read normally; murk tells a vault file that is not in a commit from one whose object was not downloaded: it walks up the vault's path to the first tree the commit has, and no entry there for the next path component (a commit from before the vault's directory existed, or one that deleted it) means no vault file;
         - the recorded commit no longer in the repository (a rewritten and garbage-collected history), or no commit recorded: fetching cannot bring it back; review, then `--re-add` (**limit**: murk has no other bound to fall back to);
         - a vault revision that is not a vault, whose recipients do not parse, over 8 MiB, or a git failure: fetching cannot fix it; review, then `--re-add`. A missing object in a full clone (a damaged repository) can be repaired with `git fetch --refetch`, then try again.

         On a branch where the removal applies and a vault lists the key at a newer generation, the refusal first offers merging the branch that holds the removal into this branch with the murk merge driver, then the re-add. Every way out that offers `murk trust --re-add KEY` says what it does: it trusts the key again on every branch on this machine, including branches that did merge the removal, so it comes after the history fix where one exists. A repo writer who pads the history past the cap, commits junk or huge files therefore gets a refusal, never a load.
       - **Limit: an unrelated drop reads as the removal.** Another machine's drop and re-add of the key on the branch, after the bound (for example on main, after the commit a removal this machine later made on an unmerged release branch is recorded at), reads as the removal reaching the branch. Per decision 10 the key stays removed on this machine: the branch's vault is refused until this machine re-adds the key on purpose (`murk trust --re-add KEY` or `circle authorize`), and the refusal names that way out.
       - **Limit: a renamed vault file.** The walk follows one path. A drop made while the vault file had another name (before a `git mv` to the current one) is not seen; the file at the old path then has its own pin and records (see *records belong to one vault path* below).
     - on a detached HEAD,
     - outside git, and
     - on a branch this machine has never accepted, whose history is unknown, so it may be a replay.
   - **Exempt places.** Two places are exempt from the listing rule, because their vaults may still legitimately list the key until the removal is merged there:
     - a branch this machine accepted before the removal reached it, and
     - a never-accepted branch checked out at the recorded commit or an ancestor of it, with the vault file exactly as committed there (an uncommitted change to the vault file loses the exemption).
   - **In the exempt places.** Reading there works. On a branch this machine accepted before, saves work too. On a never-accepted branch a save that would keep the key is still refused. Until the removal reaches a branch this machine accepted before, the key is still a recipient there, so every secret added or rotated on that branch is encrypted to it and readable by its owner. Loads on a never-accepted branch stay history, so they never add trust, and a vault there listing the key again never drops the removal.
   - **Re-adding.** Only these clear the record, run by this release on this machine: this machine's own save that adds the key (`circle authorize`), `murk trust --re-add` naming the key, and the acceptance of another vault at this path. No load clears it, whatever its generation, and no merge does. `murk trust --re-add` for a key that the vault does not list clears the record and writes nothing, so a machine can consent before the re-add arrives. A save over an older revision that still lists the key is refused where the listing rule applies, with a message to update to the vault that removed it.
   - **The sidecar copy.** The sidecar keeps a copy of the removal records, and every read of the pin lays that copy over the pin file (see [The sidecar](#the-sidecar)). So a record that an older murk erased from the pin file still applies.
   - **Limit: records belong to one vault path.** This limit is for 3.x vaults; a 4.0 vault keeps one trust file for each vault id ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 7). The pin and the sidecar are per vault path. After `git mv .murk secrets.murk`, `murk trust --vault secrets.murk` writes a new pin with no removal records. `murk trust --shares-identity-with OTHER` deletes the pin and sidecar of OTHER, its removal records included, and does not warn that the records are gone. The pin hash uses the file name as given, with no case folding. So on a case-insensitive file system `.MURK` and `.murk` are one file but two pin paths: murk refuses `--vault .MURK` as a second file with the vault id (rule 6), and its hint, `--shares-identity-with .murk`, deletes the records kept for `.murk`. In each case a stale fork that lists a removed member loads at the other path ([THREAT_MODEL.md](THREAT_MODEL.md#vault-signatures), what it does not prevent, item 10).
   - **Merges.** A merge judges removals on every branch (see [Removed keys in a merge](#removed-keys-in-a-merge)). A removal recorded before `removed_on` existed applies everywhere ([B7](#b7-pins-written-before-014)).
9. **Counter.** When the pin's overall mark is above 0, `generation` may be at most 1,000,000 above it. Above that, the vault is refused until `murk trust`.
   - **Hard limit.** A `generation` above 2^53 − 1 (the largest integer every JSON reader holds exactly) is refused as tampering, everywhere, and `murk trust` does not accept it. A vault at exactly 2^53 − 1 can still be accepted (through `murk trust`, say).
   - **Writes near the limit.** A save or keyed merge that would be numbered above the limit is refused before anything is written (a merge stops as a conflict and the working file is left as ours), so neither ever writes a vault that every machine refuses. A merge without a key never raises the counter itself: it keeps ours'.
   - **Recovery.** To write again, restore an earlier vault (from git, or an earlier copy outside git) and run `murk trust`. That is enough outside git, where `murk trust` lowers the overall mark. In a git checkout it lowers only the branch's mark, and a save is numbered from the pin's overall mark. So on a machine that accepted a vault at 2^53 − 1 there, every save and keyed merge stays refused until that machine's pin file is deleted (the refusal names it) and `murk trust` is run again. This recovery is for 3.x vaults. A 4.0 vault keeps its marks in its trust file, and its recovery is rule 13 under [Trust in a 4.0 vault](#trust-in-a-40-vault).
   - **Forks.** The pin keeps a fingerprint (the first 16 bytes of the SHA-256 of the signature's base64 text, as hex) of the vault accepted at each branch's mark, and outside git at the overall mark. A different vault with the same generation on that branch is a fork: refused until `murk trust`. Two saves with the same counter on different branches are normal (two people saving from one revision), and the merge driver combines them.
10. **Revoked agent grants.** A key is **tombstoned** on this machine when it has a revocation id, in the vault's `revoked_grants` (see [Meta](#meta)) or the sidecar's `revoked_grants_seen`, that the sidecar's `readmitted_grants` does not hold for it. On a machine with no pin, only the vault's own set counts.
    - **A plain recipient.** A vault that lists a tombstoned key as a recipient without a grant record for it is refused on every load, current or history.
    - **A grant.** A vault that holds a grant record (with its recipient entry) or an `agents` entry for a tombstoned key is refused on a current load, by `murk trust`, by every save and by the keyed merge result check. `circle authorize` refuses a tombstoned key.
    - **History.** A history load of such a vault, which lists no tombstoned plain recipient, succeeds with a warning on stderr: "P holds a grant for K, which this machine holds as revoked (revocation ids …). It was read as history. A save, a merge or `murk trust` that keeps this grant is refused." It records no revocation id and no sighting.
    - **Recovery.** Only `murk trust --re-add KEY` lifts these refusals (see [Accepting a vault: `murk trust`](#accepting-a-vault-murk-trust)). Plain `murk trust` does not accept them.
    - Rule 5 still applies: a key in the pin's `grants` that is listed as a recipient without a current grant record is refused, so a save by murk 0.15.2 or earlier that dropped the set is still refused on a machine that saw the grant.

### Current and history loads

An accepted load is either **current** or **history**. It is current when it is newer than everything this machine accepted (its `generation` above the pin's mark) and it is checked out outside git or on a branch this machine accepted before (one with a mark from an earlier `murk trust`, own save or current load).

Any other accepted load is history:

- a branch this machine has never accepted (an unmerged pull request, say),
- a detached HEAD,
- a branch behind the mark,
- the vault already accepted,
- a different vault with the counter this machine already accepted, or
- a murk 0.13 vault once the pin holds 0.14 state ([B4](#b4-vaults-from-murk-013)).

Reviewing a pull request from a trusted signer therefore never trusts what it adds: branch protection may stop that signer from making the same change on main. A teammate added on such a branch signs there only after the change reaches a branch this machine accepted, or after `murk trust`.

### What a load records

A current load updates the pin: `trusted` becomes its non-grant recipients, `groups` is replaced, the counters move up, and the signer's verifying key and the registry entries of the vault's trusted recipients are recorded in `signers` where none was pinned. Keys that a current load drops from `trusted` are recorded in `removed` (rule 8). In the sidecar, a current load adds the vault's `revoked_grants` to `revoked_grants_seen`, records a sighting of each grant key on the branch checked out (rule 10 and [Meta](#meta)), and records the members of each group the vault deleted in `deleted_groups`. It records each group the vault creates, changes or deletes in `groups_changed_at`, with the vault's generation. A group the pin holds with no entry reads as the pin's `generation` as it was before the load, and the next pin write records that.

Every accepted load also records the value record (`group_values`, rule 7) for each mark that moves to the vault: the branch's and, for a current load, the overall one. An entry holds the vault's generation and its digests, and the digests it replaced (rule 7, Replaced values). A load of the vault at a mark with no entry records one there (the first load after an upgrade). A load with no value record anywhere is not judged by the group value rule, and records one. Entries for branches with no mark are dropped.

A load that is its branch's next state (its `generation` above that branch's mark) but not current, because this machine accepted a higher counter on another branch, is still history for `trusted`, `groups`, `signers` and grants. It records removals all the same: each key that `trusted` holds, that the vault accepted at the branch's previous mark listed (`members_at_mark` in the sidecar), and that this vault no longer lists, is recorded in `removed` (rule 8), and leaves `trusted`. A key added only on another branch is not among them, because the branch's previous mark never listed it. Where the sidecar has no members for the branch yet (a mark set by an older murk), such a load records nothing.

A history load only narrows the pin. It adds grant keys to `grants`, raises the mark of a branch accepted before (it never gives a branch its first mark), and keeps `was_signed`. It never adds a trusted signer, a verifying key or a group member, so reading history (another branch, a detached HEAD, `murk diff`) never adds trust.

A load of an unsigned vault (rule 1: a key that cannot sign, on a machine that accepted the vault) writes nothing to the pin or the sidecar. It does not raise any mark and records no removal, revocation id or sighting. **Limit:** on such a machine the rollback check compares with the mark of the last `murk trust`, own save or accepted signed load, not with the newest unsigned vault it read. So after it reads an unsigned generation 6, it still accepts an unsigned generation 5 or 4 above that mark.

When the trust came from `MURK_TRUSTED_SIGNERS`, the pin's `trusted`, `groups`, `signers`, `added_by`, `removed`, `removed_on` and `removed_at_commit`, and the sidecar's `revoked_grants_seen`, `grants_live_on`, `deleted_groups`, `group_values`, `groups_changed_at` and `group_members_seen`, are left unchanged, so the variable never widens trust that outlives it. Such a load never records a removal either. A runner that loads only with the variable therefore has no removal record. A pin write that fails during a load only warns. `murk trust` and `murk init` record their result like a current load, except that `murk trust` of a vault that already loads here records nothing (see [Accepting a vault: `murk trust`](#accepting-a-vault-murk-trust)). The machine's own save changes `trusted` only by what the save itself added and removed, compared with the file it replaced. So a save over a vault read as history does not trust the keys that vault carried. Likewise, once this machine holds a trust decision for the vault, an own save replaces in `groups`, and stamps in `groups_changed_at`, only the groups whose membership it changed against the file it replaced, and it records in `group_values` only the values it changed (on the mark's record, or else the overall one). So a save on a branch from before a group change does not pin that branch's older membership or values. Limit: a save that does change a group on such a branch pins that group's membership as the branch has it, plus the change; it is a member's own decision. Nothing from a refused or unverified vault is ever written to the pin.

### Registry entries

A registry entry is believed only from a vault signed by an already-trusted signer (whose own key matched), or one the user confirmed with `murk trust`. A pinned key is never replaced. An entry pinned on another signer's word counts only while that signer may vouch for its recipient, by the rule in *The vouching rule* below, which also applies to every entry already pinned. Binding a key to someone's name lets the signer speak as them, so it must not reach further than the signer could reach itself, and must not outlast the signer's own standing.

A save signs the registry it writes, so on a machine with a pin it writes only the keys this machine confirmed (plus the writer's own). It never writes an entry the loaded file claimed that this machine did not confirm, and never one this machine pinned on another signer's word. A teammate's key therefore reaches every machine through the next write by anyone who confirmed it. When no pin file exists at save time (for example with no home directory, or under `MURK_NO_SIGNER_PIN` before this machine wrote a pin), the loaded entries are carried forward. On a machine with no pin yet, a load under `MURK_TRUSTED_SIGNERS` writes a pin with no `signers`, so the next save there writes only the writer's own entry.

**Registry entries depend on whoever added them.** When the pin takes a verifying key for a recipient from the registry of a vault signed by someone else, it records that signer in `added_by`. A save never writes an entry this machine holds on another signer's word. Otherwise the save would vouch for it under the writer's name, and other machines would keep it after the adder is removed.

**The vouching rule.** An entry for recipient R counts when it has no `added_by` (it was independently confirmed, see below), or when its adder:

- is trusted here and not recorded as removed,
- has a key that counts by this same rule (an ssh-ed25519 adder's key is its own recipient string), and
- is a member of every group that holds R: R's pinned groups, the groups of the vault being accepted, and each group an accepted vault deleted while R was in it (the sidecar's `deleted_groups`, with its members at deletion).

murk works the rule out from the confirmed entries outward, so a chain of vouches counts only back to a confirmed key, and entries that vouch only for each other never count. The rule applies when a key is read (`TrustPin::pinned_key`: every load, `murk trust`, a merge, `murk diff`, a grant's anchor) and when a vault is recorded.

The rule asks for membership of the groups as pinned and of the vault's groups, not for membership before the change. So when one vault adds both the adder and the recipient to a group, the entry stays. That is safe: from that vault on, the adder is a member of the group, so the entry lets them speak as no one in a group they could not change themselves.

**Dropped entries.** When this machine records a vault (a load, `murk trust`, including `--re-add`, or its own save), it judges every entry by the rule, with the groups as pinned before and the vault's groups when the vault replaces them, and drops each entry that fails. So an entry goes:

- when its adder is removed,
- when its recipient joins a group the adder is not in, or the adder leaves a group the recipient is in,
- when a group the recipient is in is deleted and the adder was not in it, and
- when the entry of its adder goes, transitively.

A dropped entry stays dropped: it does not count again when its adder is trusted again, joins the group, or is re-added. The vault that drops it never pins the same key for the recipient again, even when that vault's signer may vouch for the recipient: a vouch for that key takes effect from a later vault. So the recipient's next signed write is refused as unconfirmed until one of these happens:

- `murk trust` confirms the key after its fingerprint is checked with the recipient, or
- a later vault carries the key, signed by someone who may vouch for the recipient. A save writes only keys its machine confirmed, so in practice this is a group member who confirmed the key.

`murk trust` pins the signer's key as confirmed even when the vault it accepts drops the signer's entry for that same key. An independently confirmed entry is never dropped this way.

**Deleted groups.** The sidecar keeps a deleted group's members for as long as the record exists, and the record goes only when an accepted vault holds a group of that name again. Until then, an entry for a former member counts only from another former member of that group. A former member whose key this machine holds on a non-member's word therefore stays refused as unconfirmed until `murk trust`, or a vouch by a former member. This is needed because rule 7 lets a vault signed as a former member re-create the group, so a key a non-member bound to that name would let the non-member re-create it with themselves in it. It applies to fresh pins and to pins upgraded from 0.15.3 or 0.15.4, which kept the same records.

Where nothing is recorded, the rule applies when the key is read:

- **A merge** writes no pin. Each side is judged with the entries this pin believes, under the common ancestor's groups when the ancestor is an authority, and the ancestor with the entries this pin believes. So an entry the pin does not believe never makes a side or an ancestor count (see [Keyed merge](#keyed-merge)). `murk diff` judges a revision the same way.
- **`MURK_TRUSTED_SIGNERS`** gives each signer's key itself: a signer's key comes only from the variable, and the pin is used only to tell a forgery (a key other than the one pinned for a signer the variable does not name) from an untrusted signer. Such a load leaves the pin unchanged, so it drops nothing.
- **A pin written before this rule** may hold an entry that breaks it. That entry does not count, and the next vault recorded here drops it.
- **A grant's anchor** holds the keys that counted when the grant was minted (see [The key file and its anchor](#the-key-file-and-its-anchor)). A member whose entry does not count is left out of the anchor.

An entry with no `added_by` was **independently confirmed**. It is the signer's own key in a vault the user accepted with `murk trust` after its fingerprint was shown, or this machine's own key (its own save or `murk init`). `murk trust` confirms only the signer's key. It shows every recipient, but it pins the other recipients' registry entries on the signer's word, with the signer in `added_by`, so they are dropped if that signer is removed.

Nothing else confirms an entry. A vault signed by the recipient's key and accepted while the adder was still trusted proves only that someone holds that key, and the adder chose that key. If the adder bound their own key to the recipient's name, the adder signed that vault. Another trusted signer whose registry carries the same entry does not confirm it either, because their machine may have pinned it on the adder's word. Pins written before 0.14 have no `added_by` ([B7](#b7-pins-written-before-014)).

### The pin

The pin is `~/.config/murk/signer-pins/<hash>.json`, mode `0600`, written atomically. A pin write refuses a symlink at the path. A read follows it. The hash is over the repository's common git directory plus the vault's path in the checkout, so every worktree of a repository shares one pin. Outside a repository it is over the resolved absolute path. A pin that exists but cannot be parsed is an error, never an empty pin.

`~` is `HOME`, else `USERPROFILE`. When the variable murk takes is empty or a relative path, murk warns once and uses no home directory: it reads and writes no pin and no sidecar, and reads no stored key. Such a path would resolve against the working directory, often a checkout, so a file that the repository commits there would pass for this machine's pin. An empty `HOME` does not fall back to `USERPROFILE`.

**Pin and key directories that a repository tracks.** An absolute `HOME` can be at or above a checkout (`HOME=/workspace` in a container, for example), so a repository can put files in the pin directory, the key directory (`~/.config/murk/keys`) or the agent key directory (`~/.config/murk/agent-keys`). murk checks each of these directories when it resolves it, before it takes the pin lock:

1. When no ancestor of the directory (the directory included) holds a `.git` file or directory, murk runs no git command and uses the directory.
2. Otherwise murk runs `git ls-files` from the directory, or from its nearest ancestor that exists. So the repository that git finds from there answers: the vault's checkout, an outer checkout around a nested repository, the main checkout of a linked worktree, or a submodule. murk removes the git variables that change which repository, index or paths git uses (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR` and others), and sets `GIT_LITERAL_PATHSPECS=1`, `GIT_NO_LAZY_FETCH=1` and `GIT_TERMINAL_PROMPT=0`.
3. When the index of that repository lists a file in the directory, or the git command fails, murk warns once with the file or git's error. It then uses no pin and no sidecar, as with no home directory, or reads and stores no key in that directory (`MURK_KEY` and `MURK_KEY_FILE` still work).

An untracked directory inside a work tree (a `HOME` that is a dotfiles repository) works as usual. Each resolution asks git again, so a long-lived process sees a file that git starts to track. Under the pin lock murk runs no `git ls-files`: it uses the answer from just before the lock.

Limits: the check reads only the index of the one repository that git finds from the directory. It does not see a file that the index no longer lists (removed with `git rm --cached`, or only in history), a file copied into the directory from elsewhere, a file that an outer repository lists below a nested repository, or a repository whose work tree is set elsewhere (`core.worktree`) with no `.git` entry above the directory. A change to the index between the check and the pin lock is not seen until the next resolution.

Every update (an accepted load, `murk trust`, a save) re-reads the pin under an exclusive lock on `<hash>.lock` and writes from that fresh copy. A load's acceptance is re-checked against it first. A load that read the pin before another process accepted a newer revision is then refused as rolled back instead of writing its stale view back.

murk writes the pin from four places only: `murk trust`, `murk init`, a load that passed the trust check, and this machine's own save. These rules hold for murk's own code, against other OS users and against repository content. They do not protect the pin from the same OS user: any process that runs as the user can edit the pin file directly.

The pin has these fields:

- `trusted`, `grants`, `groups`, `vault_id`, `generation` and `was_signed`
- `ever_trusted`: every key ever trusted here
- `branches`: per-branch high-water marks
- `head` and `branch_heads`: fingerprints of the vaults accepted at those marks
- `signers`: canonical recipient → pinned verifying key
- `added_by`: recipient → the signer whose registry entry pinned its key
- `removed`: canonical key → the generation it was removed at
- `removed_on`: canonical key → the branches whose accepted history contains its removal
- `removed_at_commit`: canonical key → the commit checked out when this machine made or accepted its removal
- `accepted_pre_upgrade`: branch → the SHA-256 fingerprint of the murk 0.13 file `murk trust` accepted there (the key is `""` outside git, see [B4](#b4-vaults-from-murk-013))

`removed`, `removed_on` and `removed_at_commit` belong to one vault: accepting a vault with another `vault_id` clears them.

### The sidecar

Next to each pin, murk keeps a sidecar file, `<hash>.lineage.json`, under the pin's lock. murk 0.15.2 and earlier never open it, so an older murk that rewrites the pin cannot drop what it holds. Every pin write writes the sidecar first and the pin second, both atomically. The sidecar has these fields:

- `v`: the sidecar version, 1
- `vault_id`: the pin's vault id when this release last wrote the sidecar
- `repo_dir`, `path` and `identity_siblings`: where this vault lives, and the paths that `murk trust --shares-identity-with` retired (rule 6)
- `deleted_groups`: group name → its members when an accepted vault deleted it (rule 7)
- `removals`: canonical key → a copy of the pin's three removal facts for it (`at`, `on`, `at_commit`; rule 8)
- `revoked_grants_seen`: canonical grant key → every revocation id this machine accepted on a current load or own save (rule 10)
- `readmitted_grants`: canonical grant key → the revocation ids `murk trust --re-add` re-admitted
- `grants_live_on`: canonical grant key → branch (`""` outside git) → the commit checked out at the latest current load, own save or `murk trust` there whose vault held the key's grant record (`""` with no commit)
- `members_at_mark`: branch → the canonical recipients of the vault accepted at that branch's mark (see [What a load records](#what-a-load-records))
- `group_values`: branch (`""` for the overall mark) → the value record of the vault accepted at that mark: its generation, and digests of its group values and of the recording key's own personal values (rule 7)
- `groups_changed_at`: group name → the generation of the accepted vault that last created, changed or deleted it (see [Keyed merge](#keyed-merge))
- `group_members_seen`: group name → canonical member → the last change to that member's place in the group this machine accepted: in or out, the vault's generation, and the branch (`""` outside git). A merge or save may not put back a member recorded as out (rule 7)

These rules apply to the sidecar:

- **Copy on read.** When the pin file holds a removal record that the sidecar's `removals` lacks, or holds one with a larger generation, a wider or absent `on`, or another `at_commit`, a read of the pin takes the pin lock and writes the sidecar. The pin file stays as it is. A read that finds nothing to copy takes no lock and writes nothing. Under `MURK_NO_SIGNER_PIN` there is no copy. When the sidecar cannot be written, murk warns once ("cannot copy the removal records for P into F: E. An older murk component under this HOME can still erase them") and the command goes on.
- **Overlay.** Every read of the pin lays `removals` over the pin file before any rule sees it. A key the pin file lacks gets the sidecar's record. For a key in both, the generation is the larger of the two, `removed_on` is the union of both sets (no entry on either side means every branch), and the pin file's `removed_at_commit` is kept when it has one. Then every key in `removed` leaves `trusted`. The overlay only narrows: it never removes a record and never adds trust.
- **Divergence.** When the overlay restores a key that the pin file no longer records as removed, murk keeps it removed and warns once: "the trust pin for P no longer records K as removed, but the copy of this release does. An older murk component (0.15.2 or earlier) under this HOME probably accepted a vault that lists them". The warning names the components to look for and `murk trust --re-add`. The next pin write mirrors the record back into the pin file. The recovery when the re-add was not deliberate (restore, `murk trust`, rotate) is in [Upgrading from murk 0.15](https://murk.interrupted.sh/guides/upgrading/#when-murk-says-the-pin-no-longer-records-a-removal).
- **Another vault.** A sidecar whose `vault_id` differs from the pin's is ignored, with a warning, and the next write replaces it.
- **No pin file.** A sidecar whose pin file is missing applies when it holds any record (removals, revocation ids, re-admissions, sightings, deleted groups, retired paths, members at a mark, value records or group change generations) and the vault at the path has the sidecar's `vault_id`. It then counts as a pin with those records and no trust decision, so a load still needs `murk trust`. So deleting a corrupt pin file, as its error says, keeps the sidecar's records.
- **Lost sidecar.** murk cannot tell a missing sidecar from a pin written before sidecars existed, so a pin with no sidecar loads with no warning. Its `deleted_groups`, `revoked_grants_seen` and the other sidecar records are then gone, and rules 7 and 10 judge without them. The value record is written again by the next load of the vault at a mark, and a missing `groups_changed_at` reads as the pin's `generation`. The removal records stay, because the pin file holds them too. Losing both files resets this machine's trust for the vault: a load checked against the pin needs `murk trust`. A missing pin alone does not stop a load under `MURK_TRUSTED_SIGNERS` or a grant load. A grant load reads no pin. A load under the variable still reads a pin and sidecar that exist, so a corrupt pin is an error and a surviving removal record still applies (rule 8). "Losing the trust files" in [THREAT_MODEL.md](THREAT_MODEL.md#vault-signatures) says how to keep and restore them.

### Publication and locks

There are two locks: the **vault lock**, `<vault>.lock` next to the vault file, one for each checkout path, and the **pin lock**, `<hash>.lock` next to the pin, which every worktree of a repository shares.

- A thread takes the vault lock before the pin lock, never the reverse, and holds at most one vault lock and one pin lock, or one **4.0 lock set** (below).
- While it holds the pin lock or a 4.0 lock set, it takes no other lock and runs no signature, prompt or editor. A request for a lock while the thread holds one is an error ("internal error: lock order …"), not a wait.
- **4.0 writers take a lock set.** A writer of a 4.0 vault or its trust file, and a keyed load that can write the trust file, takes the **4.0 lock set**: the **vault id lock** `pq-<vault id>.lock` in the pin directory, and the pin locks of every pin candidate of the vault path (the repository identity, the vault's real and lexical paths, and each sibling worktree's real path), together, in sorted order of their paths, before any other pin lock and with no lock taken after the set. The vault id is the header id of the vault being judged or written, read before the set is taken. Under the set it computes the candidates again; when the set it computes is not within the set it holds (a `git init` or a `git worktree add` ran while it waited), it releases every lock of the set, waits as a publish does before its next attempt, and starts again, at most 16 times, and otherwise writes nothing. An empty candidate set is never verified. The trust file and the loss witness it reads and writes are fixed by the vault id ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 7); the candidates only name the pins whose 4.0 marker it writes. So every writer of one vault id on this machine holds the same vault id lock, in every checkout, clone, worktree and git layout, and writers of different vaults never wait for each other's id lock. A 3.x writer takes one pin lock as before, and no vault id lock. A load at a new place that failed the lineage check (rule 7, First use at a place) is read-only and records nothing, so it takes no lock set: it is judged against the records it read, and is not judged again under the lock set.

A save (`save_vault`, and so every write command and the bindings' writes), the keyed merge driver's write of `%A`, and the re-sign of `murk trust` publish in three steps:

1. **Snapshot.** Read the pin, the sidecar and the target file (the vault file, or `%A`), and keep their bytes, with the branch and the commit checked out, as a token.
2. **Prepare.** Without the pin lock, run every check against the snapshot, build the meta, encrypt and sign, and write the result to a temporary file next to the target.
3. **Publish.** Take the pin lock and read the token again. When it is unchanged, rename the temporary file over the target. A save then records itself in the pin and the sidecar under the same lock. A merge writes no pin: the next load records its result. When the pin, the sidecar, the branch or the commit changed, release the lock, wait a random time, and start again from step 1. The wait before attempt n is up to 25 ms × 2^(n − 2), at most 400 ms, so the waits of one command add up to at most 4.8 s. After 16 attempts, stop and write nothing ("nothing was written: the trust state for P changed 16 times while murk was saving, because other murk processes on this machine (for example in other worktrees of this repository) were saving at the same time. Running the command again is safe."). When the target file changed, stop at once and write nothing ("P changed on disk while murk was saving, so murk did not overwrite it. Nothing was written."), because the change the caller asked for was made to the file as it was.

**The pin lock and a read-only pin directory.** This paragraph and its two cases apply to 3.x vaults only. A 4.0 write always needs the 4.0 lock set and a writable trust file ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 7). For a 3.x vault there is no pin lock with no home directory, or with no pin file, no sidecar and `MURK_NO_SIGNER_PIN` set: only the target file is compared. Otherwise the publish needs the pin lock, and taking it creates the pin directory and opens `<hash>.lock` for writing. When that fails because the directory is read-only (permission denied, or a read-only file system):

- With no pin file and no sidecar for the vault, the publish goes on without the pin lock and writes no pin. It still compares the target file, and starts again when a pin or sidecar appeared since the snapshot. A save then warns that the vault file is written but the trust pin is not updated. A merge warns that it wrote the file without the pin lock.
- With a pin file or a sidecar, the publish fails and writes nothing: another process that shares the directory may still change the pin. The error names the read-only directory, says to run murk with a writable `HOME`, and says that `MURK_NO_SIGNER_PIN` does not help on a machine that has a pin for this vault.

A command prints its success line only after the publish.

A restart keeps the vault that the command loaded and changed. Every CLI write and binding write holds the vault lock from its load to its exit, so no murk writer changes the vault file at that path meanwhile.

### Accepting a vault: `murk trust`

`murk trust` is the explicit trust step. It is needed:

- once per vault on each machine (a fresh clone, a new laptop, the first run after upgrading from 0.13),
- on each machine when a newly authorized age-key teammate first writes, and
- whenever a load is refused for a reason a human can accept.

It shows:

- the vault id and counter,
- the signer's name and full key (the name is chosen by whoever wrote the file),
- the signer's **signing-key fingerprint** (`SHA256:` and the unpadded base64 SHA-256 of the 32 verifying-key bytes, the `ssh-keygen -l` form), marked "trust on first use" when this machine has not confirmed it, and
- every recipient with its fingerprint, marked as new or removed since this machine last trusted the vault, and
- with a value record for the branch (or the overall one), one line per group: whether its values are as this machine last accepted them, or how many changed (rule 7, Group values). A machine with no record, such as a fresh clone, prints none.

Then it asks (or takes `--yes`). Accepting confirms only the signer's signing key (see [Registry entries](#registry-entries)). You should check the fingerprint with its owner out of band. `murk trust --print-key` prints one's own, and `murk init` prints it for a key that is not yet authorized.

What `murk trust` does depends on the vault it accepts. A murk 0.13 file is handled as in [B6](#b6-murk-trust-on-013-files). For other files:

- **A signed vault that already loads here**, current or as history, is left as it is unless `--re-add` names a key. `murk trust` says that the vault is already trusted and records nothing: no mark, no trusted signer and no removal. Each recipient change it shows is marked "(not recorded: already trusted)". So a vault on a branch never accepted here, or on a detached HEAD, stays history. Its changes are recorded when they reach a branch this machine accepted, through a current or next-state load. A removal that this machine cleared with `--re-add` therefore does not come back from a `murk trust` of an older revision that does not list the key.
- **An unsigned or stripped vault.** `murk trust` re-signs it with the key you run it with, when that key can sign. The re-signing is a save: a 3.0 vault numbered past the mark, and the branch gets a mark, so commit the result. A key that cannot sign accepts an unsigned vault without signing it: the first acceptance, or a recipient, grant or group membership that rule 1 refused. It accepts a stripped vault by forgetting that a signed version was seen. Where only a signature makes the vault acceptable (an unsigned vault under `MURK_TRUSTED_SIGNERS`, say), it refuses: "this vault must be re-signed to be trusted, and your key cannot sign".
- **Another vault's file.** Accepting it replaces the trust state for that vault.
- **Anything else** is pinned as shown, a rollback or fork acceptance resetting the branch's mark.

`murk trust` refuses vaults signed by a grant key, with a changed signing key, or with a `generation` above 2^53 − 1. It also refuses to run for a grant identity. It never accepts a vault that `MURK_EXPECTED_VAULT` refuses, two vault files with one vault id (see `--shares-identity-with` below), or a revoked agent grant (see `--re-add` below).

A vault signed by a key recorded in `removed` is refused on every branch, and one that lists such a key is refused where its removal applies (rule 8). It is accepted only when each such key is named with `--re-add KEY` (its public key or its name in the vault). Naming it takes the key out of `removed`. When the vault does not list a named key, `murk trust --re-add` shows that the vault does not list it, asks, clears the record and writes nothing: "K can be listed again in P on this machine. The vault file is unchanged".

`--re-add KEY` also re-admits a revoked agent grant (rule 10). murk shows the key, the vault's signer, and each revocation id this machine holds for the key, with where it comes from (the vault's set, or seen on this machine). After confirmation it adds exactly those ids to `readmitted_grants`, takes the key out of the pin's `grants`, and removes every sighting of the key from `grants_live_on`. When the vault lists the key and its own set holds an id for it, murk signs the vault again without the re-admitted ids. A key that cannot sign is refused there. When the vault does not list the key, the vault file is not written. A later revocation of the key gets a new id, which still counts. A name that is neither a removed key nor a revoked grant is an error.

`--shares-identity-with OTHER` chooses this path when another vault file in the checkout has the same vault id (rule 6). OTHER must be a vault file in the same checkout with the same header vault id. murk records OTHER in the sidecar's `identity_siblings`, so it refuses OTHER on this machine from then on, and deletes OTHER's own pin and sidecar when they hold the same vault id. It does not delete the file OTHER. It runs only when this path's and OTHER's files are 3.x vaults and neither path's trust records say 4.0; otherwise it refuses and changes nothing (rule 6).

To revert a vault on purpose, accept the older file with `murk trust` and make a write. The steps are in [Rollback and deliberate reverts](https://murk.interrupted.sh/concepts/recipients-signatures/#rollback-and-deliberate-reverts).

### Trusted-signer entries

`MURK_TRUSTED_SIGNERS` and an agent grant's key-file anchor use one entry format. An age signer is `age1…:<verifying key>` (the recipient, a colon, the base64 Ed25519 verifying key). An ssh-ed25519 signer is its public key line. `murk trust --print-key` prints the entry for the current key. In `MURK_TRUSTED_SIGNERS` entries are separated by commas or newlines. An invalid entry, or an age key without its verifying key, is an error.

**CI.** A fresh runner has no pin. `MURK_TRUSTED_SIGNERS` (from a protected CI secret, in the entry format above) names the keys allowed to sign and the verifying keys their signatures must verify under. Never set it in a workflow file in the repository: that file is repository content, so whoever can push can choose the signers. Nothing from it is written to the pin as trust, and no load under it records a removal. Without a pin there is no rollback mark on a runner. A runner without a pin trusts every named signer for every group's membership and values. Name only signers you trust for every group the runner reads. This includes the runner's own personal values of keys that a group holds.

`MURK_EXPECTED_VAULT=<vault id>:<minimum generation>` (from a protected CI variable) names the vault a runner may load: a 32-character lowercase hex vault id, and a whole number from 0 to 2^53 − 1. Every keyed load, every grant load (after the signature check, before any record is decrypted) and every merge side is refused when its `vault_id` differs or its `generation` is below the minimum, with or without a pin. The refusal comes after the pin's own refusals. `murk trust` cannot accept it. A value that does not parse is an error. So is a value with three parts ("this release of murk does not check a revision"), and a value that is set but empty ("set but empty — a CI secret or variable is usually missing"): to turn the check off, unset the variable. `murk verify` prints `<vault id>:<generation>` of the vault it checked on stdout, when it does not refuse the vault and the vault has an id. `murk verify --signature-only` does not read the variable at all (see [Verification on load](#verification-on-load)).

**Opting out.** For a 3.x vault, `MURK_NO_SIGNER_PIN` (present with any value) stops murk creating or writing the pin and its sidecar, the copy on read included. It does not stop murk reading a pin that already exists: every rule then applies against that pin and its sidecar, and both stay as they were. `murk verify` says that it read the pin and did not update it. A save or keyed merge still needs the pin lock when a pin or sidecar exists, so the variable does not help with a read-only pin directory there (see [Publication and locks](#publication-and-locks)). With no pin, or with no home directory (an unset, empty or relative `HOME`, see [The pin](#the-pin)), murk does not switch the trust check off: every signed vault is refused unless `MURK_TRUSTED_SIGNERS` names its signer, and rollback and stripped-signature detection are off. For a 4.0 vault the variable does not opt out of anything: every 4.0 write is refused while it is set, and a 4.0 load reads the trust file as usual ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 7).

### Historical revisions

`trust::assess_revision` checks an older revision against `ever_trusted` without rollback or group checks, and never writes the pin, so a revision signed by a teammate revoked since still verifies. `murk diff` uses it for the revision it compares against. The merge driver judges the common ancestor by the current anchor instead (see [Keyed merge](#keyed-merge)).

The revision is verified before anything in it is decrypted. murk checks its MAC and signature as a load does and refuses a revision that fails. It then checks the signer against the local trust pin, which is read and never extended. The signer must be one this machine ever trusted, with its pinned verifying key.

When this machine has a trust pin for the vault or `MURK_TRUSTED_SIGNERS` is set, `diff` exits non-zero rather than show a revision that is refused, that fails verification, or that your key cannot decrypt. With neither, it shows the revision under a "not trusted on this machine" warning.

An unsigned revision is shown with a warning that its integrity rests on git when your key cannot sign (an ssh-rsa, hardware or plugin key) and `MURK_TRUSTED_SIGNERS` is unset. An unsigned revision from before 0.14 is covered in [B8](#b8-diff-of-pre-014-revisions). Under `MURK_STRICT` the "not trusted on this machine" case is refused instead.

`diff` runs on a working vault this machine does not trust yet, because it is the review step before `murk trust`. It says so on stderr. It still fails on a broken MAC or signature.

### Header reads

The MAC and the signature need a key, so a command that only reads the plaintext header checks nothing. Anyone who can write the repo can drop an `expires_at` or `revoked_at`, or edit a description, and the command shows the edit as fact.

`ls`, `info`, `circle`, `skeleton`, `agent plan`, `policy show` and `doctor` (its rotation check) never load the vault, so they keep working on one this machine has not trusted yet. Run with no key (no `MURK_KEY`, no `MURK_KEY_FILE`, no stored key for the vault), each prints this line to stderr, once, in human and `--json` mode alike:

```
warn unverified header — read without a key, so nothing here is integrity-checked
```

A run that has a key is not labelled, but is not checked either: these commands do not load the vault with it.

`murk rotate --list` is the exception, because its exit status gates scripts. A gate must not be passable by editing the header, so the result is verified whenever it can be:

- **With a key**, the vault loads through the full load path first (MAC, signature, this machine's trust verdict), and the load records the pin like any load. The report comes from the verified vault. Deleting `revoked_at` or `expires_at` from the header then fails the command (non-zero, no report) instead of reporting that no keys need rotating. So does a vault this machine does not trust, or a key that cannot open it. The command never falls back to an unchecked read.
- **With no key**, nothing can be checked. The command reads the schema as written and prints the unverified warning. Under `MURK_STRICT` (or agent context) it refuses the result by exiting 1: in human mode instead of `ok`, in `--json` mode after printing it.

### Bindings

The Python and Node bindings load through `load_vault` like the CLI. Each module-level call (`load`, `get`, `export_all`/`exportAll`, `add`) loads the vault, with no option to skip the check. They update the pin exactly as the CLI's load does. A refusal or a failed integrity check raises the binding's trust error, with the message the CLI prints. A grant key with no anchor, or reading a 2.x vault, is a trust refusal too. Warnings about an accepted vault reach the caller as `vault.warnings`. [Bindings](https://murk.interrupted.sh/reference/bindings/) names the error types and the warnings.

A loaded `Vault` object is a snapshot of its `load()`. Its `get` and `export` read that state and do not check the vault again. A revoke of the reading key, a policy change, a change to this machine's trust, or a new revision after the load reaches the object only through a new `load()`. For a grant key, `get` and `export` check the grant's expiry each time, but against the grant record from the load. The object's `add` and `describe` load the vault from disk first and then replace the object's state. The MCP server works differently: before each tool call it hashes the vault file. It keeps its loaded state while the bytes are unchanged, and checks and loads the file again when they changed.

---

## Agent grants

### What must hold

- A grant never opens the meta, so it never sees the MAC key, names, groups, other grants or signers.
- A grant trusts a vault only by its signature, checked against signers named outside the vault.
- A grant never writes.
- A grant stops reading at the earlier of its record's expiry and its key file's expiry. The murk binary enforces this. It is not cryptographic.

### What a grant holds

An agent grant is never a recipient of the meta, which holds the MAC key, every name, group, grant and signer. It gets two things only:

- the `scoped` copies of the keys in its scope, encrypted to its pubkey, and
- its own record: `agents[<grant pubkey>]`, an age blob encrypted to its pubkey alone, holding `{"name": "<grant name>", "grant": {pubkey, scope, issued_at, expires_at, issuer}}` (the same fields as its `meta.grants` entry, and nothing else). murk rewrites the blob when the grant record changes and drops it with the grant.

### The key file and its anchor

A grant cannot check the MAC, so it trusts a vault only by its signature. The signature is checked against signers named outside the vault: its key file's **anchor**. When `murk agent grant` (or `agent init`, `agent connect`, `--renew`) writes a key file, it puts one line per trusted signer above the key, in the trusted-signer entry format (see [Trusted-signer entries](#trusted-signer-entries)). Then it writes the grant's name and expiry:

```
# murk-trusted-signer: age1…:<base64 verifying key>
# murk-trusted-signer: ssh-ed25519 AAAA…
# murk-grant-id: <grant name>
# murk-grant-expires: <RFC 3339 UTC, the record's expires_at>
AGE-SECRET-KEY-1…
```

The lines list this machine's pinned trusted signers for the vault plus the minting key. Grant keys are never among them. age ignores `#` lines, so the file is still a valid age identity file. Re-minting or renewing the grant rewrites the lines, the expiry included. Each age signer's line carries the key the pin believes for them when the grant is minted ([Registry entries](#registry-entries)). A member whose entry does not count then is left out until `murk trust` confirms their key and the grant is renewed. A line is never updated afterwards: an entry that stops counting later stays in the key file until the grant is renewed. A grant load does not judge groups, so such a line lets its adder sign only what the adder's own line already lets them sign. `MURK_TRUSTED_SIGNERS` adds to the anchor. A `murk-grant-id` or `murk-grant-expires` line that is empty, unparseable or repeated is refused, never ignored.

murk's own slot for a grant's key file is `~/.config/murk/agent-keys/<vault-hash>-NAME`. The file is always owner-only (`0600`).

### A grant load

A load whose key has an `agents` entry and cannot open the meta is a grant load, in this order, before anything is handed out:

1. **Anchor.** The key-file lines plus `MURK_TRUSTED_SIGNERS`. If both are empty, the load is refused: "this grant key names no trusted signers, so murk can't check the vault it reads: ask the operator to re-mint the grant (`murk agent grant --renew`), or set MURK_TRUSTED_SIGNERS".
2. **Signature.** The top-level view-2 `sig` must be by a signer in the anchor and verify under the anchor's key for it (the `ssh-ed25519` line for SSH signers). Nothing inside the vault, the `signers` registry included, is read for this. An unsigned vault, a signer not in the anchor and a signature that does not verify are each refused.
3. **Record.** The grant's own `agents` blob is decrypted.
   - If the key file names a grant (`murk-grant-id`), the record must be for that grant, or the load is refused.
   - The grant is bounded by the earlier of the record's `expires_at` and the key file's `murk-grant-expires`. Past either, it fails closed. So no record a trusted signer saves later, an extended expiry included, keeps a key file working past the expiry it was minted with.
   - murk-action v1.2.0 and later pass a whole grant key file as its `murk-key` input unchanged, so the key file's signers and expiry apply in CI.
4. **Values.** Only then are its `scoped` values decrypted.

The key file's expiry bounds every copy of that key file, but not its holder: whoever can edit the file can remove the line and fall back to the record. Like the record's TTL, it is a guardrail in the murk binary, not access control (see THREAT_MODEL.md).

A grant load reads and writes no trust pin, so it has no rollback check. Every write by a grant is refused ("agent grants are read-only"). A key that can open the meta always loads as an operator, even with an `agents` entry. Key files and vaults from before 0.14 are covered in [B9](#b9-grant-key-files-and-grants-from-older-murk).

### Revoking a recipient revokes the grants that trust it

A grant's key file trusts the signers recorded in the grant (`anchors`) when it was minted, and nothing updates a key file afterwards. So revoking a recipient also revokes:

- every agent grant whose anchors name that key,
- every grant with no recorded anchors (minted before they were recorded, or emptied by a meta writer), because an unknown anchor is treated as trusting every signer, and
- a grant whose key file in this machine's agent-key slot trusts the revoked key, even if its recorded anchors were trimmed.

Revoking a grant's own key never revokes other grants. Each such grant's scope is marked as owing rotation, like after `murk agent revoke`. murk deletes the grant's key file in its own slot and tells you to delete any other copy and re-mint the grant.

murk cannot reach the other copies: one written with `--out`, handed to the agent host, or made on another operator's machine. Such a copy still trusts the revoked key. It accepts a vault signed by that key, including one built from a copy of the vault from before the revoke that still carries the grant, and the agent reads that signer's values.

A copy that carries `murk-grant-expires` stops working at that expiry, whatever the vault's record says. A copy without it is bounded only by the record, which that signer can rewrite ([B9](#b9-grant-key-files-and-grants-from-older-murk)). Deleting every copy and re-minting the grant closes it sooner. murk also prints the revoked key's trusted-signer entry, to remove from `MURK_TRUSTED_SIGNERS` in CI and anywhere else it is set.

---

## Merge

`murk merge-driver` is git's merge driver for vault files (`murk setup-merge-driver` installs it). git supplies the three paths (`%O`, `%A`, `%B`) and the vault's path `%P`. The result replaces OURS. It merges non-conflicting secret changes automatically.

### What must hold

- The driver never merges a vault as text, and never exits 0 with a file murk cannot read as a vault.
- A keyed merge in which the ancestor, ours or theirs fails authentication writes nothing: the working file stays ours byte for byte, nothing is signed, and the pin is unchanged. An input that murk cannot parse is the one exception: the driver writes conflict markers, which never load as a vault.
- An ancestor is an authority on what changed only when this machine would accept it now, judged without this machine's groups: an ancestor is older than this machine's last group change by nature.
- A keyed merge result changes the groups this machine accepted only as ours or theirs, signed by a member of the group, holds the change. The ancestor never vouches for a group change: its groups, and groups a side keeps from it, reach a signed result only on a member's signature on that side.
- A merge credits a change to group G only to ours or theirs, signed by a member of G, numbered after this machine's last change to G, whose state differs from the common ancestor's. The ancestor never vouches, and a two-way merge credits nothing. So a stale branch tip a member signed, which only carries an older state of G, vouches for nothing.
- A keyed merge result changes a group's value, or the merging key's own personal value, only as ours or theirs, signed by a member of the group (by the owner, for a personal value), holds the change and differs from the common ancestor for it. The merging key's signature vouches for nothing the merge carried.
- A keyed merge result never puts a member back into a group this machine accepted them leaving, where ours has them out, and never holds a value that the branch's own record or the overall record replaced, unless ours holds it, whatever the sides' signatures: whoever writes the commits chooses the common ancestor.
- A keyed merge never signs a vault that this machine would refuse, and never writes a vault that every machine would refuse.
- A clean merge without a key never changes anything the meta covers. A keyless merge with field conflicts exits 1 and may write changed covered fields under ours' MAC, so the file does not load where its covered content differs from ours.
- A merge judges key removals and revoked agent grants on every branch.
- A merge writes no pin.

### Inputs

The driver merges as vaults only when murk reads all three inputs as vaults. Otherwise:

- **Both branches created the vault** (empty base, two vaults murk reads, for example `murk init --vault .murk.staging` on each branch). Two separate vaults cannot be merged. The driver writes ours and theirs into OURS between conflict markers, exits 1, and says how to keep one side (`git checkout --ours` or `--theirs`) and which secrets the other side holds, to add again.
- **No input is or could be a vault** (the `.murk.*` pattern also matches files such as `.murk.bak` holding notes, or a `.murk.json` without vault keys). The driver merges the files as text with `git merge-file`, as git would without a driver: it exits 0 for a clean merge, and 1 with conflict markers in OURS for a conflict. A file `git merge-file` cannot merge (binary) is left as OURS with exit 1. A clean result that could be a vault but does not read as one is refused as below.
- **Anything else**: some input is or could be a vault, but murk cannot read every side. An input could be a vault when it is valid JSON whose top-level object has a `recipients`, `secrets`, `meta`, `vault_name` or `vault_id` key, or when it is not valid JSON and, after a byte-order mark and whitespace, starts with `{` or uses one of those names as a JSON key (`"secrets":`). An input that starts with a UTF-16 byte-order mark is judged by its decoded text. This covers a vault re-saved with a BOM, as UTF-16 or with a stray line, a renamed key, a newer format version, and a vault emptied or overwritten on one branch. The driver writes ours and theirs into OURS between conflict markers, exits 1, and names each side it cannot read, with the reason. When a side is a vault murk reads, the message says the file is a vault and advises `murk verify`. Otherwise it says the file may be a vault and advises merging it by hand.

A vault merge that would exit 0 first reads the written file back. If it does not read as a vault, the driver refuses as above.

### Keyed merge

**With a key** (`MURK_KEY`, `MURK_KEY_FILE`, or the stored key of the vault at `%P`, found as every other command finds it and not looked up in strict and agent mode), the driver checks both sides against the trust pin of `PATH` (git's `%P`, default `.murk`).

A keyed merge authenticates all three inputs before it merges anything.

**The ancestor.** The common ancestor must pass its MAC check (when the merging key can read it) and, when signed, its signature check under the key pinned for its signer. An ancestor that fails is refused (see **A failed input** below). An ancestor that passes is an **authority** only when the merging key can read it, it is signed, and `trust::ancestor_verdict` accepts it: its signer is in the current trusted set (the pin's, or `MURK_TRUSTED_SIGNERS`), was not recorded as removed, and it is the same vault as the pin and both sides. With an authority the merge is three-way. Without one it is **two-way**: the result is ours, every entry where ours and theirs differ is a conflict ("ours and theirs differ here, and no authority shows which side changed it, so the merge keeps ours"), and nothing is signed when any entry differs; a two-way merge with no differences (its content equals ours) is clean, and the merging key signs it. The first conflict names the reason ("the common ancestor is not an authority on what changed (…)"). One exception: when ours and theirs are both murk 0.13 files (no `vault_id`, `generation` 0), the merge is three-way over the ancestor as it is. That choice looks at ours and theirs only, never at the ancestor. An ancestor from before 0.14 is covered in [B5](#b5-merges-with-013-inputs).

**The sides.** The driver then checks ours and theirs the way a load does:

- MAC and valid signature,
- a signer this machine trusts, and not a grant,
- the same `vault_id` (which two vaults copied from one 0.13 vault share, see [B4](#b4-vaults-from-murk-013)), and no second vault file with that id in the checkout (rule 6),
- `MURK_EXPECTED_VAULT`, when it is set (rule 6),
- for a side that changed the vault, a `generation` above the ancestor's ("rolled back: it changed the vault but its generation … is not above the common ancestor's …").

Group changes are judged against the authority ancestor's membership. A side's `generation` is compared with the ancestor's, not with the pin's mark. A branch saved on another machine legitimately carries a lower counter than this machine has accepted, and its content enters the merge only as its change from the ancestor. A side written by murk 0.13 is judged as [B5](#b5-merges-with-013-inputs) says.

**A failed input.** When the ancestor, ours or theirs fails, or the sides are different vaults, the driver writes nothing and exits 1. The working file stays ours byte for byte, and the message names the input ("theirs failed its authenticity check: …"). Nothing is signed and the pin is unchanged. An input that does not parse is handled under [Inputs](#inputs): conflict markers, which never load, so `git add` cannot settle the file on one side by accident.

**The result.** A merge that would change a group's membership relative to ours is a conflict when the merging key is not a member of that group. With a pin that holds a trust decision, each change the result makes to the pinned groups (a member added, or a member who is still a recipient removed, judged per group as rule 7 judges it, with the sidecar's deleted groups) must also be made by ours or theirs: a side that holds the change, has a v2 signature by a member of that group as pinned, is numbered above the generation this machine last saw that group change at (`groups_changed_at`; a group with no entry reads as the pin's `generation`), and differs from the authority ancestor for that member. For a group the pin does not hold, each member must be in it on a side signed by one of that side's own members that differs from the ancestor. The ancestor never vouches for a group change: it says which side changed what, not who may change it. With no authority ancestor no side made a change, so nothing is credited. Otherwise the merge is a conflict: "the merge changes the membership of group G from what this machine accepted, and no side that holds the change is signed by a member of G, numbered after this machine's last change to G, and made the change in this merge" (`trust::unvouched_group_change`). Before that, a result that puts a member back into a group this machine accepted them leaving, where ours has them out (rule 7), is a conflict whatever the sides' signatures (`trust::reversed_membership`). When both sides only carry the change from their common ancestor, the message says so: load the branch that holds it, if this machine accepted that branch before and its vault is above that branch's mark, or review it and run `murk trust --vault PATH` on that branch. Otherwise it names `murk trust --vault PATH` on the branch that holds the change. Each group value and each personal value of the merging key that the result changes from this machine's value record for the branch (rule 7; never the ancestor) must be made by ours or theirs: a side that holds the result's value, is signed by a member of the group as pinned (by the owner, for a personal value), and differs from the authority ancestor for that value. A removal in a group with no member who is a recipient, and a personal value's removal, need nothing. A two-way merge credits nothing. The merging key's signature vouches for none of it (`values::merge_violation`). With no value record for the branch or overall, ours is the record when it is the vault at the mark; otherwise a group value that differs from ours is a conflict: "this machine has no record of group values for this branch yet; run a murk command on this branch (for example `murk ls`), then merge again". A keyless merge needs none of this: it writes a clean result only when its covered content equals ours. A merge that leaves a group holding values with no member who is a current recipient is a conflict too ("after the merge, group G has no member who is a recipient …"): a merge has no `--allow-orphan`. Otherwise the merged vault gets a fresh MAC, `generation = max(ours, theirs, highest accepted) + 1`, and a v2 signature by the merging key (none if that key cannot sign). Before it signs, the driver judges the result the way a load on this machine would (`trust::merge_result_refusal`). When the load would refuse it, the driver writes nothing and exits 1: "this machine would refuse the merged vault, so murk does not sign it: …". This includes a member's first signed write: a merging key whose own signing key this machine has not confirmed yet cannot sign a merge. One ordinary save first confirms it. A keyed merge that would be numbered above 2^53 − 1 exits 1 and writes nothing, so the working file stays OURS (rule 9 under [Trust](#trust)).

**Publication.** The driver writes `%A` under the pin lock (for a 4.0 vault, the 4.0 lock set), as [Publication and locks](#publication-and-locks) states, and writes no pin. The next load records the result as any load does.

### Removed keys in a merge

A merge judges removals on every branch, whichever branch it merges into (rule 8 under [Trust](#trust)).

- A side signed by a key this machine recorded as removed is refused.
- A side that lists a removed key that the authority ancestor does not list is refused, at any generation. At or below the generation of the removal it is refused as rolled back. Above it, the message says that the side may re-add the key on purpose or be a stale fork, and gives the two ways to accept a deliberate re-add (keep that side and run `murk trust --re-add`, or `murk circle authorize` on this branch first). A side measured against a two-way ancestor has no authority ancestor, so it is refused whenever it lists a removed key.
- A side that only still lists the key because the authority ancestor did (a branch forked before the removal) passes this check. The merge then reports a conflict, because only one side removed a recipient. Take one side and redo the other side's change with murk.

A merged result that lists a removed key where the removal applies is a conflict, whatever the sides' generations ("K was removed from this vault at generation G on this machine, and the merged result lists them …"). Elsewhere (a branch this machine accepted before the removal reached it), some side numbered above the removal must list it, or the merge is a conflict. Nothing is signed in either case. A side's `generation` may be below the pin's mark. Let M be the higher of the pin's overall mark and the ancestor's `generation`. When M is above 0, a side's `generation` may be at most 1,000,000 above M. A side that sets a secret back to an older ciphertext, signed by a trusted signer, looks the same as a normal edit by that signer, so the merge accepts it.

A removal made on a branch while the removed member kept writing on another needs a manual recovery. The steps are in [Merging a removal into a branch the removed member wrote to](https://murk.interrupted.sh/guides/offboarding/#merging-a-removal-into-a-branch-the-removed-member-wrote-to).

### Revoked agent grants in a merge

A keyed merge writes the union of both sides' `revoked_grants` (see [Meta](#meta)), and gives an id to a grant record that the clean result drops. A result that holds a grant record for a key tombstoned on this machine (rule 10), or lists such a key as a plain recipient, is a conflict and nothing is signed ("the merged result holds agent grant key K, which this machine holds as revoked …").

### Keyless merge

**Without a key**, the driver merges cleanly only when the merge changed nothing the meta covers. In each of these cases it exits 1 and writes nothing (when there are no merge conflicts):

- the merged secrets, recipients, schema or policy differ from OURS,
- THEIRS changed the encrypted meta (groups, grants, GitHub pins or signers),
- THEIRS' `generation` or `vault_id` differs from both BASE and OURS, or
- the merged `generation` is above 2^53 − 1.

Then you abort the merge and redo it with a key. A clean keyless merge keeps OURS' meta and MAC, is unsigned until a keyholder's next write or `murk trust`, and warns that the meta was not regenerated.

### Refusals and conflicts

The refusals that write nothing (no key, the save-counter limit, an unaccepted 0.13 side, an agent grant key, an input that fails authentication, a result this machine would refuse, a failed write of the merged vault, and any other error of the vault merge) leave OURS unchanged without markers. Each says so plainly: nothing was written, the working file is still ours, theirs was not merged, and committing it as it is drops their changes. If a failed write left the file different from ours, the message says that it may hold part of the merge instead. It then says how to finish (set the key and redo the merge, or keep one side and redo the other side's changes). A merge with field conflicts exits 1 and says that the file keeps ours for each conflict, keeps ours' integrity data, and must not be committed as it is.

### The driver in git

git passes the vault's path as `%P` (`murk merge-driver -- %O %A %B %P`) so the driver reads the right trust pin and finds that vault's stored key. A driver line without `%P` is covered in [B11](#b11-merge-driver-lines-from-before-014).

A merge done without the driver (GitHub's web merge, merge queues) either conflicts textually or produces a vault whose MAC and signature fail, so it is never served.

**Cherry-pick and revert.** A cherry-pick, a revert and `git apply --3way` of a vault commit run the driver with the commit's parent (for a revert, the commit itself) as the common ancestor.

- When that ancestor is an authority, the change applies as in git, and the merging key signs the result. That includes a change this branch already contains or later undid: it comes back.
- When the ancestor is not an authority, the merge is two-way and keeps ours.
- When the side's vault file is older than the ancestor's (a revert commit cherry-picked, or a file restored over later vault work), the side is refused as rolled back, and the working file stays ours byte for byte. So `git revert` of a vault commit that a later vault commit follows stops with a conflict.
- Reverting the newest vault commit needs no merge: git writes the older file, and the next load refuses it as rolled back until `murk trust` (rule 6).

The driver also takes git's merge base as given and cannot tell that ours already contains theirs. A branch that carries an earlier genuine vault file on an older parent commit merges cleanly and applies that change again. A genuine revision from a stale fork merged as theirs reverts the changes ours made since ([THREAT_MODEL.md](THREAT_MODEL.md#vault-signatures), what it does not prevent, items 8, 10 and 11).

---

## Post-quantum vaults (format 4.0)

> **Draft.** This section specifies the vault kind that `murk init --pq` will create. So far murk implements part of it: `murk init --pq` makes a 4.0 vault; `circle authorize`, `group create`, `group add --member` and `group confirm` add members and groups and confirm pairs; `circle revoke` (with `--delete-groups` and `--allow-orphan`), `group rm` and `group rm --member` remove them; the merge driver merges 4.0 vaults with a key and without one; `export`, `get`, `add`, `rm` and `describe` load and save one; `murk trust` makes a trust decision, the recovery of rule 7, `--re-add` of a removed member and `--unverify`; `MURK_TRUSTED_SIGNERS` and `murk verify --signature-only` take pair entries. Every other command refuses a 4.0 vault. Where this section and the rest of this document differ, this section holds for a 4.0 vault, and the rest holds for every 2.x and 3.x vault. A 2.x or 3.x vault is never converted to 4.0, and a 4.0 vault is never converted back.

In a post-quantum vault every member and every agent grant has a post-quantum age key (`age1pq1…`, stanza tag `mlkem768x25519`), and every member signs with ML-DSA-44 (FIPS 204). `shared` and group values are encrypted with a symmetric key that belongs to their audience, wrapped with age once for each member of the audience. Private values and everything written to an agent grant are age files to their one reader. The key layer (member seeds, the ML-DSA-44 key, fingerprints and recovery phrases) is specified with the post-quantum keys and is only referred to here.

### What must hold

- **Audiences.** Every value keeps the audience it has in a 3.0 vault ([Secrets](#secrets)): `shared` to every member except agent grants, `grouped` to the members of its group, `scoped` (private) to one recipient, a grant included. A write, and a keyed merge, encrypts each value it writes to the membership of its audience in the result. No rule in this section makes an audience wider than that.
- **Post-quantum only.** Every age file that a 4.0 vault stores has only `mlkem768x25519` stanzas, besides at most one GREASE stanza. Every recipient is an `age1pq1…` key. A legacy, SSH, `github:` or plugin recipient is refused.
- **Audience keys.** Only a member of an audience makes or holds its key, and whoever makes a replacement key is in the audience that results. An audience key opens only the ciphertexts written while its audience had exactly the members it was wrapped to. A member never gets a key that opens a ciphertext written before they joined the audience.
- **Removal.** No save made from a state that has seen R's removal from an audience produces a ciphertext that R can open, and no merged current vault holds a ciphertext under an epoch whose audience included R after R's removal ([Membership changes](#membership-changes), [Merges in a 4.0 vault](#merges-in-a-40-vault)). A branch that has not yet seen the removal can still publish ciphertexts that R opens until it is merged with the removal.
- **Writers outside the audience.** Where one party writes a ciphertext that another party reads, the writer needs only the reader's public key, and the result is readable by the reader alone. A party that may not read an audience never writes into it.
- **Bound ciphertexts.** A ciphertext decrypts only as the value of its own vault, format, audience, epoch (where it has one), slot and secret name. A ciphertext moved to another place fails, and murk reports tampering.
- **Current epochs only.** A value under an epoch that is not its audience's current epoch never loads, and no merge result carries one. Two branches that each add values to an existing audience, with no membership change, merge cleanly.
- **Signers through recipients.** A signature counts only as the signature of the recipient whose registry entry (the pair of recipient and signer fingerprints) this machine believes. Entries are believed under the 3.0 rules of [Registry entries](#registry-entries). Trust, removal and grant revocation key off the recipient.
- **Signed always.** An unsigned or stripped 4.0 vault is never loaded and never re-signed.
- **Values only their writers change.** A member's private value loads on its owner's machine only when the owner's key wrote it. A group's value changes on a member's machine only in a vault that a member of the group signed. On a branch that a machine accepted a value on, an earlier value of that name never loads or merges again there, whoever signed it, and a keyed merge credits no group change that carries a state of the group this machine saw replaced ([Value encryption](#value-encryption), V1 and V2; [Trust in a 4.0 vault](#trust-in-a-40-vault), rule 10, V7, and rule 14, V3 to V6).
- **Grants.** A grant never opens the meta, never writes, and checks a vault only by its signature against pairs named outside the vault.
- **Readable history.** murk never writes a 4.0 vault larger than it can read back from git history.
- **Older murk.** murk 0.14 and later report a 4.0 vault as a version they do not support, never as a parse error or as tampering.

The tests the implementation must have are in [What must hold: tested refusals](#what-must-hold-tested-refusals), and the properties its invariant harness must check are in [Properties the implementation's invariant harness must check](#properties-the-implementations-invariant-harness-must-check).

### Keys and names

A member's key is the 32-byte seed of the key layer. The seed is the member's age post-quantum identity (`AGE-SECRET-KEY-PQ-1…`). The member's ML-DSA-44 signing key is generated from the FIPS 204 seed `blake3::derive_key("murk.vault.signing.mldsa44.v1", seed)`. So one recipient has exactly one verifying key, as an age key has in 3.0 ([Trust](#trust), rule 4).

Each member has two fingerprints, defined by the key layer:

- the **recipient fingerprint**: SHA-256 over `murk.recipient.fp.v1`, a zero byte, and the canonical recipient string as age's `Display` prints it (UTF-8), and
- the **signer fingerprint**: SHA-256 over `murk.signer.fp.v1`, a zero byte, and the 1,312-byte ML-DSA-44 verifying key.

Both are written `SHA256:` followed by the unpadded standard base64 of all 32 bytes. A **pair** is a recipient fingerprint and the signer fingerprint of its verifying key. A **pair entry** is the text `pq <recipient fingerprint> <signer fingerprint>`.

The vault stores each full key once: the recipient key in `recipients`, the verifying key in `bindings`. Every other reference to a member is its recipient fingerprint: the keys of `scoped`, `agents` and `bindings`, the `signer` of the signature, the meta's names, groups, grants and revocations, the trust records, grant anchors and `MURK_TRUSTED_SIGNERS`. A signer is never named by its signer fingerprint alone.

**Display.** Human output names a member by their display name and the short form of their recipient fingerprint, labelled with its kind: `alice recipient SHA256:Xy3kP0aQ` (`SHA256:` and the first 8 characters). Output about signatures shows `signer SHA256:…` as well. When two members in one listing share a short form, murk shows the full fingerprint for both. Every out-of-band check (`murk trust`, `murk trust --print-key`, `--re-add`, the bundle that `murk init --pq` prints) shows the full pair. A command that takes a member accepts a display name, a full recipient key or a full recipient fingerprint, and a short form only when exactly one member matches it. Pins, anchors and `MURK_TRUSTED_SIGNERS` take full fingerprints only.

**Machine-readable output.** `murk circle` run without a key prints the full recipient keys, one per line, for piping. Every `--json` output gives the full recipient key and both full fingerprints. Machine-readable output never gets a display label in place of a key.

### File layout

```json
{
  "version": "4.0",
  "created": "2026-12-05T00:00:00Z",
  "vault_name": ".murk",
  "repo": "https://github.com/org/repo",
  "vault_id": "0123456789abcdef0123456789abcdef",
  "generation": 12,
  "recipients": ["age1pq1…", "age1pq1…", "age1pq1…"],
  "bindings": {
    "SHA256:<alice>": "<base64 ML-DSA-44 verifying key>",
    "SHA256:<bob>": "<base64 ML-DSA-44 verifying key>"
  },
  "schema": { "DATABASE_URL": { "description": "postgres connection string" } },
  "envelopes": {
    "shared": { "epoch": "<32 hex>", "wrap": "<base64 age file>" },
    "groups": { "prod": { "epoch": "<32 hex>", "wrap": "<base64 age file>" } }
  },
  "agents": { "SHA256:<grant>": "<base64 direct seal>" },
  "secrets": {
    "DATABASE_URL": {
      "shared": "<base64 sealed value>",
      "scoped": { "SHA256:<bob>": "<base64 direct seal>", "SHA256:<grant>": "<base64 direct seal>" }
    },
    "STRIPE_KEY": { "shared": "", "grouped": { "prod": "<base64 sealed value>" } }
  },
  "meta": "<base64 sealed meta>",
  "sig": { "signer": "SHA256:<alice>", "v": 3, "sig": "<base64 ML-DSA-44 signature>" }
}
```

- `recipients`: every member and every agent grant, as full `age1pq1…` keys, each once.
- `bindings`: the signer registry. It maps a recipient fingerprint to that member's verifying key. It is the 3.0 meta `signers` ([Meta](#meta)) moved into the header, so that a grant load and `murk verify --signature-only` can read the signer's key without the meta. Which entries a save writes, and which a load believes, follow [Registry entries](#registry-entries) ([Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault)).
- `envelopes`: `shared`, and one entry for each group in the meta, keyed by group name. Each entry has the audience's current `epoch` and the `wrap` of its key.
- `secrets.*.shared`, `secrets.*.grouped` and `meta`: sealed with an audience key. `secrets.*.scoped` and `agents`: direct seals ([Value encryption](#value-encryption)).
- The meta holds `recipients` (recipient fingerprint → display name), `groups` (group → recipient fingerprints), `grants`, and `revoked_grants` (keyed by recipient fingerprint). A grant record names its `pubkey` and `issuer` by recipient fingerprint, and its `anchors` as pair entries. The meta has no `mac`, `mac_key`, `signers` or `github_pins`. Its exact encoding is in [Encodings](#encodings).

**No MAC.** A 4.0 vault has no BLAKE3 MAC. Every member can sign, an unsigned 4.0 vault is refused for every key, and nothing ever re-signs one ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 1). So the signature covers everything the MAC would cover, and the binding of each ciphertext ([Value encryption](#value-encryption)) ties it to its place.

### Version

A 4.0 vault has `version` `4.0`. This release reads only minor 0 of major 4: a `4.N` file with `N` above 0 fails the load with "written by a newer murk", because a 4.0 reader refuses every field it does not know ([Encodings](#encodings), Strict reading), and a later minor may add one. A major version above 4 fails the same way. This release reads majors 2, 3 and 4, writes `3.0` for every vault that is not post-quantum and `4.0` for every post-quantum vault, and never writes a vault in the other kind.

The 4.0 layout keeps every field that the 3.x parser of murk 0.14 and later needs, with the same JSON type: `version`, `created`, `vault_name`, `recipients` (a list of strings), `schema`, `secrets` (with a string `shared` in each entry), `meta` (a string) and `sig` (`signer`, `v`, `sig`). Those builds ignore the new fields and reach their version check:

- murk 0.14 to 0.15.3 report "unsupported vault version: 4.0. murk … supports vault versions 2.x and 3.x".
- murk 0.15.4 and later report that the vault was written by a newer murk, for any major version above 3.

Their merge driver cannot read a 4.0 side, so it writes conflict markers that name it ([Inputs](#inputs)). A load of a 4.0 vault never fails with a JSON error in these builds. A 4.0 layout change that breaks this is not allowed.

### Load-time validation

A 4.0 vault passes the checks of [Load-time validation](#load-time-validation) with these changes, before anything is decrypted:

- `recipients`: each an `age1pq1…` key that the age crate parses as a post-quantum recipient. Any other key type fails the load: "this post-quantum vault lists a key that is not post-quantum (…)".
- **Live references** must name a current recipient by full recipient fingerprint: the keys of `bindings`, `scoped` and `agents`, the `signer`, and in the meta the names, group members and each current grant's `pubkey`.
- **Grants and members.** In the header alone: a key with an `agents` entry has no `bindings` entry, and a recipient with neither is a member whose entry this revision does not carry, never a grant. Once the meta is open: the keys of `agents` are exactly the current grants' `pubkey`s, no group holds a grant, and a grant record never names a key with a `bindings` entry ([Trust](#trust), rule 5). The `shared` audience is the recipients that are not grants.
- **Historical references** are checked by type only (a full recipient fingerprint, or a pair entry): `revoked_grants` keys, a grant's `issuer`, and its `anchors`. They may name keys that are no longer recipients.
- `bindings`: each value exactly 1,312 bytes in canonical padded base64. No two entries have the same verifying key.
- `epoch`: 32 lowercase hex characters. No two envelopes in one file have the same epoch.
- Every `wrap` and direct seal is an age v1 file with at most one stanza whose tag ends in `-grease`, and every other stanza `mlkem768x25519`. The p256 post-quantum tags that `src/quantum.rs` also counts as post-quantum (`mlkem768p256tag`, `mlkem768p256tagv2`) are refused in a 4.0 vault, because they are plugin recipients. The number of other stanzas equals the size of the audience: the members of `shared`, the group's members (checked once the meta is open), and 1 for a direct seal.
- Every sealed value names, in its first 25 bytes, the format byte, the current epoch of its audience and its write number (V1, [Value encryption](#value-encryption)). A value under any other epoch fails the load: "secret K (audience A) is sealed under epoch E, which is not the audience's current epoch: the vault may have been tampered with".
- `shared` exists, and every group in the meta has an envelope and no other group does (checked once the meta is open). `shared` in a secret is empty only for a secret with no shared value.
- `sig` is present, with `v` 3 and a `signer` that has a `bindings` entry.

### Audiences and envelope keys

An **audience** is the set of recipients that may read a ciphertext:

| Audience | Members | Holds |
| -------- | ------- | ----- |
| `shared` | every recipient except agent grants | the `shared` values and the meta |
| group `G` | the members of `G` in the meta | the `grouped` values for `G` |
| private `R` | the recipient `R` alone (a member or an agent grant) | `R`'s `scoped` values, and for a grant its `agents` record |

`shared` and each group have one **audience key**: 32 bytes from the operating system's random number generator. Each key has an **epoch**: 16 random bytes, made with the key and never reused. The `wrap` is one age file, one `mlkem768x25519` stanza for each member of the audience. Its plaintext is the domain tag `murk.vault.envelope.v1`, a zero byte, the vault id (16 bytes), the audience (as in the binding below), the epoch (16 bytes) and the key (32 bytes). An unwrap that finds another vault id, audience or epoch than the envelope's place fails the load as tampering.

**Envelopes exist for the life of the audience.** `murk init --pq` makes the `shared` envelope. The save that creates a group makes its envelope, and the save that deletes the group deletes it. So the first value in an existing group goes under the epoch both branches already share. A group's creator is its first member (`create_group` in `src/groups.rs`), so only a member makes the key.

**Private values and grants use direct seals.** A private value and everything written to an agent grant (its `scoped` copies and its `agents` record) are each one age file to that recipient alone:

- **Writers outside the audience.** When an operator changes a value in a grant's scope, the save re-encrypts the grant's copy with the grant's public key alone (`resync_grant_private` in `src/save.rs`), and the record is written the same way (`agents::blobs_for` in `src/agents.rs`). A symmetric key wrapped only to the grant cannot be used for that: the operator could not unwrap it.
- **The maker of a key holds it.** A grant or private envelope made by an operator would give that operator the key for every later copy. A direct seal has no key that outlives one value.
- **No first-value race.** A direct seal has no epoch, so two branches that each add a private value or a grant copy merge by ciphertext, as in 3.0.

The cost is about 2.4 KB per private value and per grant copy or record.

**Grant scopes.** As in 3.0, a grant's scope holds shared values only: `agent grant` refuses a key with no shared value (`src/grants.rs`), and the copies follow the shared value. A grant never gets a copy of a group value.

**Who writes what another reads.** These are all the places in a 4.0 vault where the writer is not the reader:

| Ciphertext | Written by | Read by | Rule |
| ---------- | ---------- | ------- | ---- |
| A grant's `scoped` copy | any operator who changes the shared value, or mints, renews or re-scopes the grant | the grant | Direct seal with the grant's public key. |
| A grant's `agents` record | any operator who changes the grant record | the grant | Direct seal with the grant's public key. |
| A private value | its owner (`--group me`) | its owner | Direct seal with the owner tag (V2, [Value encryption](#value-encryption)), which only the owner's key makes, so the owner's load refuses one that another key wrote. Another operator never writes it: a save and a keyed merge carry it byte for byte, and a revoke deletes it. |
| A `grouped` value | a member of the group (`add_grouped_secret` and `check_foreign_groups` in `src/secrets.rs` refuse anyone else) | the group's members | Sealed with the group key. A member's machine accepts a changed value only in a vault that a member of the group signed, and never an earlier value on a branch it accepted a later one on ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 14). |
| A `shared` value and the meta | any member (the saving key is always a recipient, [Recipients](#recipients)) | every member | Sealed with the `shared` key. |
| A new wrap for `shared` or a group | a member of that audience who is also in the resulting audience | its members | A rotation needs the old values' plaintext ([Membership changes](#membership-changes)). |
| Any of the above, in a keyed merge | the merging key | as above | The merge carries every ciphertext it does not change byte for byte. It re-seals a value only under an epoch it can open on both sides and whose resulting audience holds the merging key, and makes a fresh wrap only for an audience it is in ([Merges in a 4.0 vault](#merges-in-a-40-vault)). |

**The meta** is sealed with the `shared` key, slot kind meta. Its audience is the same as in 3.0 (every recipient except agent grants).

### Value encryption

Each audience key `K` gives one AEAD key: `blake3::derive_key("murk.vault.audience.xchacha20poly1305.v1", K)`. Values are sealed with XChaCha20-Poly1305 (RustCrypto `chacha20poly1305`, already a dependency of age) and a 24-byte nonce from the operating system's random number generator, new for each seal.

A sealed blob is, before base64: the format byte `0x04`, the epoch (16 bytes), the write number (8 bytes, big-endian, V1 below), the nonce (24 bytes) and the AEAD output (ciphertext and 16-byte tag).

The **binding** of a ciphertext is the domain tag `murk.vault.seal.v1` and a zero byte, then these fields, each variable field as an 8-byte big-endian length followed by its bytes:

1. the format byte, 1 byte (`0x04` for a sealed blob, `0x05` for a direct seal),
2. the vault id, 16 bytes,
3. the audience kind, 1 byte (`0x01` shared, `0x02` group, `0x03` private), then the audience name (empty for shared, the UTF-8 group name, or the 32 bytes of the recipient fingerprint),
4. the epoch, 16 bytes (empty for a direct seal),
5. the write number, 8 bytes big-endian (V1),
6. the slot kind, 1 byte (`0x01` secret value, `0x02` meta, `0x03` grant record, `0x04` a member's own private value, V2),
7. the secret name, UTF-8 (empty for the meta and a grant record).

A sealed blob uses the binding as its AEAD associated data. A **direct seal** is an age file to one recipient whose plaintext is the binding followed by the value (for a member's own private value, the binding, the owner tag of V2, then the value). After it decrypts, murk compares the binding with the ciphertext's place and refuses a mismatch as tampering, before the value is used.

So every ciphertext decrypts only in its own vault, format, audience, epoch, slot and name. murk compares the epoch in a sealed blob with the envelope's before it decrypts. A save keeps the bytes of every value it did not change and whose audience it did not rotate, so ciphertext comparison in the merge driver works as in 3.0. The binding has no vault `generation` for the same reason: it has the write number of the value instead (V1), which does not change while the value is kept.

V1 and V2 below, and V3 to V7 of [Trust in a 4.0 vault](#trust-in-a-40-vault), are specified and not built yet. Their rows are pending.

**V1. The write number.** Every sealed blob and every direct seal carries a **write number**: the `generation` of the write that sealed it (a save, or a keyed merge that re-seals the value or makes a fresh key for its audience). It is in the binding, so the AEAD tag authenticates a sealed blob's write number, and a direct seal carries it in its plaintext. A save or merge that keeps a value keeps its bytes, write number included. Only a value that a write seals gets that write's number, and a rotation re-seals every value of its audience with its own. So unchanged ciphertexts stay byte-equal, a keyless merge is unchanged, and each value costs 8 bytes more. A load refuses as tampering a value whose write number is 0 or above the vault's `generation`: "secret K (audience A) says it was written at generation N, above this vault's generation M: the vault may have been tampered with". A member of the audience can seal any write number up to the generation they sign. So the number orders a value only against the values this machine accepted (rule 14 under [Trust in a 4.0 vault](#trust-in-a-40-vault)). It never shows when a value was written.

**V2. A member's private value is written by its owner.** A member's private value (a `scoped` entry whose recipient is not an agent grant) is a direct seal with slot kind `0x04`. Its plaintext is the binding, a 32-byte **owner tag**, and the value. The owner tag is BLAKE3 in keyed mode, with the key `blake3::derive_key("murk.vault.private.owner.v1", seed)` from the owner's 32-byte seed, over the binding followed by the value. Only the holder of the owner's seed can make it, and only the owner reads the value, so only the owner's load checks it. The binding and the tag are compared before the value is used.

- **Who is refused.** Every writer but the owner: a trusted member who writes a direct seal into another member's `scoped` slot with the member's public key, whatever its slot kind or write number. A direct seal in a member's `scoped` slot with another slot kind than `0x04`, or with a tag that does not verify, fails the owner's load, and the owner's save and keyed merge, with: "your private value of K in P was not written with your key (the vault is signed by S): someone else wrote it. Nothing was changed. Run `murk add K --group me` to replace it with a value of your own, or ask S to revert the change". Other members' loads cannot open it and do not judge it.
- **The way out.** The owner's `murk add K --group me` is the one write that goes on over this refusal, for exactly the keys the refusal names, and only when no other refusal applies. It decrypts nothing of the value it replaces. `murk trust` does not accept such a vault and refuses with the same message: the tag is checked on every load, so no record could accept it. A keyed merge by the owner judges the owner's private values of the ancestor, ours and theirs, and an input that fails is a failed input ([Merge](#merge), A failed input): the driver writes nothing and exits 1.
- **Not covered.** A grant's copies and record are written by any operator (Writers outside the audience). They carry no tag and keep slot kinds `0x01` and `0x03`. A deletion of another member's private value is not refused: the group or `shared` value then applies, as in 3.x (rule 14).
- **The cost.** 32 bytes for each private value. An honest writer pays nothing: murk writes a member's private value only with that member's key (`murk add K --group me`), a revoke deletes it, and a save or a merge carries its bytes. The 3.x rule accepted a changed personal value only from a vault its owner signed, and only for a key that also holds a group value ([Trust](#trust), rule 7, Group values). V2 covers every key, and a keyed merge by another member that carries the owner's change loads on the owner's machines, where the 3.x rule refuses it.

murk adds no primitive: age for the wraps and direct seals, XChaCha20-Poly1305 for sealed values, BLAKE3 `derive_key` for key separation.

### Encodings

Every encoding below is normative. The byte vectors in this section are part of the test suite. A field described as **length-prefixed** is an 8-byte big-endian length followed by its bytes. Base64 is standard with padding unless stated. Fingerprints in text are `SHA256:` and unpadded standard base64 of 32 bytes. Hex is lowercase.

**The binding** ([Value encryption](#value-encryption)) is, in order: the tag `murk.vault.seal.v1`, `0x00`, the format byte, the 16 vault id bytes, the audience kind byte, the length-prefixed audience name, the length-prefixed epoch (16 bytes, or 0 for a direct seal), the write number (8 bytes, big-endian), the slot kind byte and the length-prefixed secret name. The format byte, the vault id, the write number and the two kind bytes are not length-prefixed. For example, a shared value `DB` in vault id `000102…0f` (bytes 0x00 to 0x0f) under epoch `101112…1f` (bytes 0x10 to 0x1f) with write number 1 has the binding, in hex: `6d75726b2e7661756c742e7365616c2e7631 00 04 000102030405060708090a0b0c0d0e0f 01 0000000000000000 0000000000000010 101112131415161718191a1b1c1d1e1f 0000000000000001 01 0000000000000002 4442`.

**The owner tag** (V2) is the 32-byte BLAKE3 keyed hash, with the key `blake3::derive_key("murk.vault.private.owner.v1", seed)`, of the binding (slot kind `0x04`) followed by the value bytes. The plaintext of a member's own private value is the binding, the tag and the value, with nothing between them.

**The envelope plaintext** is: the tag `murk.vault.envelope.v1`, `0x00`, the 16 vault id bytes, the audience kind byte, the length-prefixed audience name, the 16 epoch bytes and the 32 key bytes, with nothing after them.

**Strict reading.** A 4.0 reader parses the vault, the meta plaintext, a grant record, and the trust file `pq-<vault id>.json` the loss witness `pq-<vault id>.witness` and the lineage cache `pq-<vault id>.lineage` by this grammar, and refuses anything else, naming the field. The lineage cache is the one exception: a cache that does not read by the grammar counts as absent and is rewritten, never refused. It is stricter than 3.0, which keeps the last of two equal keys and ignores fields it does not know.

- **Text.** UTF-8 JSON (RFC 8259) with no byte-order mark. Whitespace between tokens is allowed and ignored.
- **Keys.** Every object's keys are compared after their escapes are decoded. Two equal keys at any depth are refused. Keys and strings are compared as decoded code points, with no Unicode normalization: `"é"` (U+00E9) and `"é"` (U+0065 U+0301) are different keys.
- **Unknown fields.** Every object with fixed fields (the vault's top level, `sig`, a schema entry, `policy`, `envelopes`, an envelope, a secret entry, the meta, a grant record, an `agents` record, both trust files and their entries) refuses a field it does not list. A map (`bindings`, `schema`, `secrets`, `scoped`, `grouped`, `envelopes.groups`, `agents`, the meta's maps) takes any key its own validation allows.
- **Numbers.** Only `generation`, `sig.v`, `rotation_interval_days`, the trust files' `v` and `generation`, and the value record's `written` (rule 14) are numbers. Each is an unsigned decimal integer: no sign, no leading zero (except `0` itself), no fraction, no exponent, at most 2^53 − 1. Every other value of a number type is refused.
- **Strings.** Escapes are decoded. `\u` escapes that form a lone surrogate (a high surrogate not followed by a low one, or a low one alone) are refused. A decoded control character is allowed only where the free-text rules of [Load-time validation](#load-time-validation) allow it.
- **Base64.** Every base64 field (ciphertexts, wraps, verifying keys, signatures, the bundle body) uses the standard alphabet with `=` padding, no whitespace or line breaks, and zero padding bits. A value whose re-encoding differs from it is refused. Fingerprints use the same alphabet unpadded, exactly 43 characters, with zero padding bits.

Byte vectors, each refused with the field named:

| Input | Why |
| ----- | --- |
| `{"version":"4.0","version":"4.0",…}` | duplicate top-level key |
| `"secrets":{"DB":{…},"D\u0042":{…}}` | duplicate key after decoding |
| `"generation":1e3`, `-1`, `01`, `1.0`, `9007199254740992` | number spelling or range |
| `"generation":"12"` | wrong type |
| `"sig":{"signer":"…","v":3,"sig":"…","x":1}` | unknown field |
| `"key":"YQ"` | base64 without padding |
| `"key":"YR=="` | base64 with non-zero padding bits |
| `"description":"\ud800"` | lone surrogate |
| an `agents` record `{"name":"a","grant":{…},"extra":true}` | unknown field |

**The signed message** (view 3) is `murk.vault.sig.v3\n` followed by the compact JSON (no whitespace, as `serde_json::to_vec` writes it) of the vault without `sig`:

- top-level fields in this order: `version`, `created`, `vault_name`, `repo`, `vault_id`, `generation`, `recipients`, `bindings`, `schema`, `policy`, `envelopes`, `agents`, `secrets`, `meta`. `repo` is omitted when empty, `policy` when no policy is set, and `agents` when the vault has no grant. Every other top-level field is always present in a 4.0 vault: `vault_id` and `generation` (at least 1) always, `bindings` and `schema` even when empty;
- `recipients` in stored order;
- every JSON object that is a map (`bindings`, `schema`, `envelopes.groups`, `agents`, `secrets`, and each secret's `scoped` and `grouped`) with its keys sorted by their UTF-8 bytes;
- every struct (a schema entry, an envelope, a secret entry, `envelopes`) with its fields in the order of [File layout](#file-layout) and of the 3.0 types: an envelope `epoch`, `wrap`; `envelopes` `shared`, `groups`; a secret `shared`, `scoped`, `grouped`; a schema entry as 3.0 writes it;
- inside the structs: an envelope always has `epoch` and `wrap`; `envelopes` always has `shared`, and `groups` only when the vault has a group; a secret entry always has `shared` (`""` when it has no shared value), and `scoped` and `grouped` only when not empty; a schema entry always has `description`, and `example`, `tags`, `created`, `updated`, `rotation_interval_days`, `expires_at` and `revoked_at` only when set (tags only when not empty); `sig` has `signer`, `v`, `sig`;
- strings escaped exactly so: `"` as `\"`, `\` as `\\`, U+0008 as `\b`, U+0009 as `\t`, U+000A as `\n`, U+000C as `\f`, U+000D as `\r`, every other U+0000 to U+001F as `\u00` and two lowercase hex digits, and every other character (`/`, U+007F and all non-ASCII included) as its UTF-8 bytes. This is what `serde_json` writes.

A positive vector (the field values are placeholders, not valid keys; the vector tests serialization only): for the vault with these fields, the signed message is `murk.vault.sig.v3\n` followed by exactly

```
{"version":"4.0","created":"2026-12-06T00:00:00Z","vault_name":".murk","vault_id":"000102030405060708090a0b0c0d0e0f","generation":1,"recipients":["age1pq1example"],"bindings":{"SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE":"AAEC"},"schema":{"DB":{"description":"tab\there é"}},"envelopes":{"shared":{"epoch":"101112131415161718191a1b1c1d1e1f","wrap":"AAEC"}},"secrets":{"DB":{"shared":"AAEC"}},"meta":"AAEC"}
```

with `é` as its two UTF-8 bytes, and its fork fingerprint is `96b26d679faa00cc5afbd5a8075ca698`.

The file on disk is the same document pretty-printed (`serde_json::to_vec_pretty`) with `sig` last and a final newline. Only the signed message is canonical; whitespace in the file does not change it.

**The meta plaintext**, before sealing, is the compact JSON of an object with the fields `recipients`, `groups`, `grants`, `revoked_grants`, in that order, each omitted when empty except `recipients`:

```json
{"recipients":{"SHA256:<fp>":"alice"},"groups":{"prod":["SHA256:<fp>"]},"grants":{"codex":{"pubkey":"SHA256:<fp>","scope":["OPENAI_KEY"],"issued_at":"2026-12-06T00:00:00Z","expires_at":"2026-12-06T02:00:00Z","issuer":"SHA256:<fp>","anchors":["pq SHA256:<r> SHA256:<s>"]}},"revoked_grants":{"SHA256:<fp>":["<32 hex>"]}}
```

Maps are sorted by key, group member lists and `scope` sorted, `anchors` in the order written to the key file. A grant record always has all six fields, `anchors` included when empty. This is the form murk writes. A reader parses the meta, a grant record and an `agents` record by the strict grammar (duplicate keys, unknown fields, number, string and base64 rules), but accepts their fields in any order and an empty `groups`, `grants` or `revoked_grants` written out: the meta is sealed, and the signature covers its ciphertext, not a canonical form of its plaintext, so no second canonical form is needed. Only the signed message is canonical. A grant's own record in `agents` is the compact JSON `{"name":"<grant name>","grant":{…}}`, with the `grant` object exactly its `grants` entry, as in 3.0 ([What a grant holds](#what-a-grant-holds)).

**The members hash** of an epoch is the SHA-256 of `murk.members.v1`, a zero byte, and the 32-byte recipient fingerprints of the audience's members, sorted bytewise and concatenated, written as 64 hex characters. For two members with fingerprints of 32 bytes 0x01 and 32 bytes 0x02 it is `31d06be6a459c106ceaae2ab8405c1dd5b027dbf87921f0cf8745a789fa86e53`.

**The 4.0 trust file**, `pq-<vault id>.json` in the pin directory, one for each vault id on this machine, holds every trust fact this machine keeps for that 4.0 vault:

```json
{
  "v": 1,
  "vault_id": "0123456789abcdef0123456789abcdef",
  "kind": "4.0",
  "seq": 41,
  "places": [{ "repo": "/abs/repo/.git", "path": ".murk", "seq": 41 }],
  "accepted_heads": [{ "fork": "<32 hex>", "seq": 40 }],
  "trusted": ["SHA256:<r>"],
  "ever_trusted": ["SHA256:<r>"],
  "grants": ["SHA256:<g>"],
  "groups": { "prod": ["SHA256:<r>"] },
  "pairs": [{ "recipient": "SHA256:<r>", "signer": "SHA256:<s>", "added_by": null, "verified": true }],
  "removed": [{ "key": "SHA256:<r>", "at": 12 }],
  "pending_removals": [{ "key": "SHA256:<r>", "generation": 13, "path": "/abs/.murk" }],
  "group_removals": [{ "group": "prod", "key": "SHA256:<r>", "at": 11 }],
  "pending_group_removals": [{ "group": "ops", "key": "SHA256:<r>", "generation": 13, "path": "/abs/.murk" }],
  "generation": 13,
  "branches": { "main": 13 },
  "head": "<32 hex>",
  "branch_heads": { "main": "<32 hex>" },
  "members_at_mark": { "main": ["SHA256:<r>"] },
  "groups_at_mark": { "main": { "prod": ["SHA256:<r>"] } },
  "epochs_at_mark": { "main": { "group:prod": { "epoch": "<32 hex>", "key_sha256": "<64 hex>" } } },
  "epochs": [{ "audience": "shared", "epoch": "<32 hex>", "members_sha256": "<64 hex>", "key_sha256": "<64 hex>", "current": true, "replaced": false }],
  "values_at_mark": { "main": { "group:prod": { "DB": { "written": 12, "blob": "<32 hex>" }, "OLD": { "written": 9, "blob": "" } } } },
  "values": { "group:prod": { "DB": { "written": 12, "blob": "<32 hex>" } } },
  "deleted_groups": { "ops": ["SHA256:<r>"] },
  "revoked_grants_seen": { "SHA256:<g>": ["<32 hex>"] },
  "readmitted_grants": { "SHA256:<g>": ["<32 hex>"] },
  "grants_live_on": { "SHA256:<g>": { "main": "<sha>" } }
}
```

- The fields are the 3.0 pin's and sidecar's ([The pin](#the-pin), [The sidecar](#the-sidecar)), with every key named by its recipient fingerprint, plus `kind`, `pairs` (the registry: `added_by` is `null` for an independently confirmed pair, else the adder's recipient fingerprint), `pending_removals` (rule 12), `group_removals` and `pending_group_removals` (rule 10, Removal from a group; one record per group and key), `groups_at_mark` (branch → the groups of the vault accepted at that branch's mark, the baseline of a load's removals from a group on that branch), `epochs_at_mark` (branch → audience → the epoch and key commitment of the vault accepted at that branch's mark, keys a load on that branch knows, rule 9) and `epochs` (rule 5). `removed` holds one record per key, with the generation it was removed at: a 4.0 removal applies on every branch (rule 10), so it has no branch facts. The pin's `repo_dir` and `path` are replaced by `places`, and the sidecar's `identity_siblings` is not kept: a 4.0 path is never retired (rule 6). The sidecar's `group_values` is kept in its 4.0 form, `values_at_mark` and `values` (rule 14). Its `groups_changed_at` is replaced by the `replaced` flag of each epoch (rule 10, V7), and its `group_members_seen` (3.x rule 7, Membership changes this machine accepted) is not kept: a 4.0 group's membership changes are judged by `group_removals` (rule 10). The pin's `was_signed` is always true for a 4.0 vault and is not stored; `accepted_pre_upgrade` does not apply.
- `pairs[].verified` is the flag defined in [Salvaging a revision from before a revoke](#salvaging-a-revision-from-before-a-revoke) (Verified pairs): `true` only by a person's comparison under that definition; this machine's own pair is derived at run time and never stored as verified. It is separate from `added_by`, and it changes nothing about which pairs count or are published.
- `places` lists each checkout where this machine used the vault (rule 7, First use at a place): `repo` is the real path of the repository's common git directory, or `null` outside git, and `path` is the vault's path in the work tree, or its real absolute path outside git. It decides only whether a place is new, never a trust fact.
- `accepted_heads` holds the fork fingerprint of each vault this machine accepted for the id (each recorded mark), for the lineage check of rule 7. Only a write that lists its place (a place that passed the lineage check or the place decision) adds to it; a write that lists no place (`murk trust --unverify`) adds no head. It never makes a vault load.
- `seq` is a counter that each write of the file which adds or touches a `places` or `accepted_heads` entry increases by one; that entry gets the new value. Only a write or a load that records anything touches a place, so a plain load never rewrites the file. Recency is the entry's `seq`: `places` keeps the 64 entries with the highest `seq` and `accepted_heads` the 1024, dropping the lowest first, and among equal `seq` (one write can touch several) the first in canonical order. No entry's `seq` is above the file's. A listed place that only reads never touches its entry, so after 64 recording places it is dropped and gets the notice again. With 1024 heads the trust file grows by about 60 KB, well within the read limit, and every recording write rewrites it whole.
- A pair of a removed member stays in `pairs`, and its recipient is in `removed`.
- `epochs[].audience` is `"shared"` or `"group:<name>"` (group names cannot hold `:`).
- `epochs[].key_sha256` is the key commitment (rule 5), 64 lowercase hex characters, or `""` when this machine is not in the audience; `epochs[].current` is `true` for the one current epoch of each audience; `epochs[].replaced` is `true` once a recording on a branch whose mark held that epoch moved the mark to another epoch of the audience, or to a vault without the group (rule 10, V7). It never goes back to `false`.
- `values_at_mark` (branch → audience → secret name → entry) and `values` (audience → secret name → entry) are the value record of rule 14. An audience is `group:<name>` or `private:<recipient fingerprint>`. An entry's `written` is a write number (V1), and its `blob` is the first 16 bytes of the SHA-256 of the stored blob (after base64 decoding) as 32 lowercase hex characters, or `""` for a gone entry. `values` holds no gone entry.
- Every field is always present. Lists are written sorted by their canonical JSON. The file is read by the strict grammar: unknown fields, two equal keys, and two equal entries in a list (two pairs, removals, pending removals or epochs with the same key, two removals from a group or pending ones with the same group and key, or exactly equal elements) are refused, so a file murk cannot fully read is an error, never a partial state.

**The loss witness**, `pq-<vault id>.witness` in the pin directory, is `{ "v": 1, "vault_id": "<32 hex>" }`, read by the same grammar (rule 7, The loss witness).

**The lineage cache**, `pq-<vault id>.lineage` in the pin directory (rule 7, First use at a place), is `{ "v": 1, "vault_id": "<32 hex>", "failed": [{ "repo": "/abs/repo/.git", "path": ".murk", "head": "<commit id>", "file_sha256": "<64 hex>", "heads_sha256": "<64 hex>" }] }`. `failed` is kept in the order written, oldest first, as the one exception to sorted lists, and holds at most 64 entries, the oldest dropped first. A failure whose key is already in `failed` replaces that entry and moves it to the newest position, so no two entries have one key. The writer also drops the oldest entries until the file fits in 64 KiB. It is read as the trust file is (a regular file, no symlink or FIFO, at most 64 KiB, the strict grammar); a file that does not parse or names another vault id is ignored and rewritten.

### Membership changes

**Every change to an audience's members makes a new audience key and a new epoch, and re-encrypts every ciphertext in that audience, in the same save.**

- A removal must, so that the removed member cannot read what is written later.
- An addition must, so that the new member cannot read the old versions of values that git history keeps under the old key. A fresh key also keeps the rule that one epoch has exactly one member set, which the trust records check ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 5).

**The maker is in the result.** Only a member of the audience can rotate it, because rotation needs the old values' plaintext. And the identity that makes the replacement key must be in the audience that results, or it would hold the key of an audience it left. A change that deletes an audience makes no key and is exempt.

The changes that rotate an audience:

- `circle authorize`: `shared`.
- `circle revoke R`: `shared`, every group that held `R`, and the deletion of `R`'s private values and of the copies and record of every grant that the revocation revokes ([Revoking a recipient revokes the grants that trust it](#revoking-a-recipient-revokes-the-grants-that-trust-it)). `circle revoke` of the saving key itself is refused already ([Recipients](#recipients)).
- `group add --member`, `group rm --member`: that group. Rule 7 under [Trust](#trust) already requires a member of the group.
- `group create` makes the group's envelope, and deleting the group deletes it.
- Agent grants and private values have no audience key, so granting, revoking, renewing and re-scoping a grant only write or delete direct seals.

**Leaving a group.** `group rm G --member` naming the saving key is refused, because its maker would leave the audience it rotates: "you cannot remove yourself from group G, because the new key for G would be made by you. Ask another member of G (…) to remove you". The message names the remaining members. A removal from a group is recorded on this machine like a removal from the vault, at group level (rule 10 under Trust in a 4.0 vault, Removal from a group): a branch made before it, whose group still gives the removed member its key, neither loads nor saves here until it merges the removal. When the saving key is the group's only member there is no one to ask: the refusal says to remove the group's values and delete it with `murk group rm G`.

**A revoke that cannot rotate every group.** `circle revoke R` is refused, and writes nothing, when the saving key cannot open a group that holds `R`: a revoke that kept that group's key would publish a wrap that `R` still opens. The refusal names each such group and its other members: "you are not a member of group G, so you cannot give it a new key without R. Ask a member of G (…) to run `murk group rm G --member R` first, or to run the revoke. If no member of G can, run `murk circle revoke R --delete-groups G` to delete G and its values".

- `--delete-groups G…` deletes each named group with every `grouped` value it holds, in the same save that removes `R`. It takes only groups that hold `R`. It makes no key, so it needs no membership of the group. murk first lists the values it deletes and asks (or takes `--yes`), and marks each deleted value's schema entry `revoked_at`, so that the value is shown as owed a rotation at its source. `murk doctor` reports it until `murk add KEY --rotated` states that the value was rotated at its source, or `murk rm KEY` removes the entry; a plain write of a value does not clear it ([Salvaging a revision from before a revoke](#salvaging-a-revision-from-before-a-revoke), Adding values again). The deletion is by a non-member of the group, so every other machine refuses the vault under rule 7, as in 3.0, until a user there accepts it with `murk trust` ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 9). It is an emergency path for a group none of whose members can be reached.
- A group whose only member is `R` is orphaned by the revoke. As in 3.0 the revoke is refused unless `--allow-orphan` is passed (`src/commands/recipients.rs`). With it, murk deletes the group and its values, which makes no key, and marks their schema entries `revoked_at` as for `--delete-groups`. Other machines accept that deletion without review, as 3.0's group rule does for a group with no member left who is a recipient (`group_change_violation` in `src/trust.rs`), so 4.0 keeps that exemption ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 9).

The `revoked_at` rules of [Schema](#schema) apply, with one 4.0 change: a write never clears `revoked_at` by replacing the value. Only `murk rotate KEY` or `murk add KEY --rotated`, which state that the value was rotated at its source, clear it ([Salvaging a revision from before a revoke](#salvaging-a-revision-from-before-a-revoke), Adding values again). A removed member could read the values in git history, so the values they could read still owe rotation.

**A branch that has not seen the removal.** The rules above bind every save made from a vault that no longer lists `R` in the audience. On a machine that recorded `R`'s removal, a branch forked before it neither loads nor saves while it still lists `R`, on any branch ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 10), so nothing written there reaches `R`. On a machine that has not recorded it, a save there still seals new values under a key `R` holds, as in 3.0. When that branch is merged with the removal, the merge re-seals each such value under the merged epoch, which does not include `R` ([Merges in a 4.0 vault](#merges-in-a-40-vault)), and marks it `revoked_at`. `R` can read such a value from that branch's history.

The code must make these rules hard to break: an audience key type that only fresh generation and unwrapping construct, a wrap function that refuses a member set other than the one the key was made or unwrapped for or one that leaves out the saving key, no function that adds a stanza to an existing wrap, and a direct-seal function that takes exactly one recipient.

### Post-quantum only

- `circle authorize` in a 4.0 vault takes only a key bundle ([Authorizing a member](#authorizing-a-member)). It refuses an `age1…` X25519 key, an `ssh-ed25519` or `ssh-rsa` key, `github:USER`, a plugin recipient and a bare `age1pq1…` key, each with a message that names the kind: "this vault is post-quantum: it takes only post-quantum age keys, as a key bundle (`murk init --pq` prints one). An ssh-ed25519 key is not post-quantum."
- `murk init --pq` makes or reuses only a post-quantum key. It refuses a legacy key in `MURK_KEY`, `MURK_KEY_FILE` or the stored key path, and names the source.
- `agent grant` mints post-quantum grant keys.
- Before it publishes, every save and keyed merge checks every age file it writes into a 4.0 vault by the stanza rule of [Load-time validation](#load-time-validation-1), with the stanza count of its audience. A failed check is an internal error, and nothing is written. A load refuses a bad age file first, so honest code reaches this check only through a bug: it is defence in depth, tested on the check itself and by a save that carries over a ciphertext from memory that was altered after the load.
- `murk verify`, `doctor`, `info` and `circle` report the exposure of a sealed value as that of its audience's wrap, and of a direct seal by its own header.

Classification by stanza tag shows what an honest writer encrypted to. It is not proof against a member who holds an audience key ([THREAT_MODEL.md](THREAT_MODEL.md#post-quantum-vaults)).

### Signatures in a 4.0 vault

A 4.0 vault carries signed view 3 in the top-level `sig`, and nothing else:

- **Message.** The domain tag `murk.vault.sig.v3\n` followed by the canonical JSON of the parsed vault without `sig` ([Encodings](#encodings), Signed message). It covers every header field, `bindings`, `envelopes`, `agents`, `secrets` and `meta`.
- **Signing.** ML-DSA-44 (FIPS 204, pure ML-DSA) in its hedged form, with a context string that names the purpose: `murk.vault.sig.v3` for a vault, `murk.enroll.bundle.v1` for a key bundle. The key layer's bundle context constant (`SignatureContext::BUNDLE` in `src/pq.rs`) is `murk.enroll.bundle.v1`. The key layer signs and verifies only with a non-empty context string, so a signature made for one purpose never verifies for another. `sig` is the base64 of its 2,420 bytes.
- **Signer.** `sig.signer` is the signer's recipient fingerprint. The verifying key is the vault's `bindings` entry for it, which every signed save holds for its own signer ([Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault)).
- **Verification.** The signer must be a current recipient with a `bindings` entry, not an agent grant. The signature must verify under that entry with FIPS 204 ML-DSA.Verify and the context string. A view other than 3 in a 4.0 vault, or a view-3 signature in a 3.x vault, fails the load as tampering. A view above 3 fails with "written by a newer murk". Whether that signer and key count is the trust check's job ([Trust in a 4.0 vault](#trust-in-a-40-vault)).
- **Verifying keys.** A verifying key is accepted only as exactly 1,312 bytes in canonical padded base64, so one key has one spelling and one signer fingerprint. It enters murk only from `bindings` and from a key bundle. The trust records, anchors and `MURK_TRUSTED_SIGNERS` hold its fingerprint.
- **Fork fingerprint.** A hedged signature differs each time the same content is signed. So the fingerprint the trust records keep for the vault accepted at a mark ([Trust](#trust), rule 9, Forks) is the first 16 bytes of the SHA-256 of the signed message, not of the signature.

An agent grant has no `bindings` entry, so it never signs a vault that loads.

### Authorizing a member

A new member hands over a **key bundle**: one line of text, `murk-bundle-pq1 ` followed by the standard padded base64 of a body, and an optional final newline. A reader accepts the line with or without that one newline (LF, or CR LF) and refuses any other whitespace, including inside the base64. The body is the recipient string as an 8-byte big-endian length and its UTF-8 bytes, then the 1,312-byte verifying key, then the 2,420-byte ML-DSA-44 signature, with no length prefix on the last two. The signature is over the domain tag `murk.enroll.bundle.v1`, a zero byte, the length-prefixed recipient string and the verifying key, under the context string `murk.enroll.bundle.v1`. A body of any other length is refused. `murk init --pq` prints the bundle, with the full pair, for a key that is not yet a member.

`murk circle authorize <bundle>`:

1. checks the bundle signature (context `murk.enroll.bundle.v1`), and refuses a bundle that does not verify;
2. refuses a recipient that is a current agent grant in the vault, or a key this machine holds as a revoked grant ([Trust](#trust), rule 10), as 3.0 does for any key;
3. refuses a bundle whose signer fingerprint the vault or this machine's trust records pair with another recipient, a removed one included;
4. refuses a bundle whose recipient this machine pins to another signer fingerprint ([Trust](#trust), rule 4: a recipient has one verifying key);
5. for a key recorded as removed, re-adds it as 3.0 does for an own save ([Trust](#trust), rule 8, Re-adding);
6. shows the bundle's full pair (`recipient SHA256:…` and `signer SHA256:…`) and asks the user to confirm it with the new member out of band, or takes `--yes`. When this machine holds no entry for the recipient, the authorizer's machine records the pair as independently confirmed either way, because it chose the key from the bundle. When it holds an entry for the recipient on another signer's word, only the interactive check or `--pair` upgrades it, and `--yes` leaves it as it was ([Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault), Independent confirmation);
7. under `--yes` without a matching `--pair`, refuses when this machine holds an entry for the recipient on another signer's word: "X's signing key is held here on Y's word, so `--yes` cannot vouch for it. Check the pair with X and run the command without --yes, or pass --pair <recipient fingerprint> <signer fingerprint>". With a matching `--pair` under `--yes`, the pair becomes independently confirmed (no `added_by`) and stays unverified ([Verified pairs](#salvaging-a-revision-from-before-a-revoke)). A save never publishes a pair the saver holds only on another signer's word, in any command;
8. adds the recipient, rotates `shared` to include them, and writes the bundle's verifying key as their `bindings` entry, a pair this machine now holds as independently confirmed.

The bundle's self-signature shows only that the holder of the signing key agrees to the pair. It does not show that the holder of the recipient's decryption key agrees: the authorizer vouches for that, as a 3.0 member vouches for a registry entry they write. The new member's verifying key is known from the authorizing save on, so their first signed save verifies under it.

**The member's own check.** A member's keyed load compares the vault's `bindings` entry for its own recipient with the verifying key its seed derives. A load never records, for the loading key's own recipient, any pair but the one its seed derives, and that pair is always independently confirmed on the member's own machine. When the vault's entry differs, the load warns: "this vault pairs your key with a signing key that is not yours (signer SHA256:…). Your next save replaces it with your own; machines that pinned the other pair will refuse your saves". The member's next save writes its own entry in place of the other, as every save writes its writer's own entry. Any trusted member can write such an entry, so this keeps the member able to save. Machines that believed the other pair keep refusing the member's saves until the vouching rule drops it there (its adder is removed or not in the member's groups). A machine that recorded the other pair as independent (the authorizer's own) keeps writing it, so every keyed merge between its branches and the member's conflicts on the member's entry. The way out on that machine is below.

**A wrong pair.** A pinned pair is never replaced, by `murk trust` or by `--re-add` ([Trust](#trust), rule 4). So when the authorizer's own machine recorded a wrong pair, the member cannot sign under that recipient on any machine that pinned it. The way out: the member makes a new key (`murk init --pq` prints a new bundle), a member authorizes it after checking its pair out of band, and the old recipient is revoked, which marks every value it could read as owed rotation (`revoked_at`). The wrong pair stays pinned as a removed member's, and stays refused.

### Signer registry in a 4.0 vault

The `bindings` map is the 3.0 signer registry. Every rule of [Registry entries](#registry-entries) applies to it, with an entry read as the pair (recipient fingerprint, signer fingerprint) and a key named by its recipient fingerprint. By reference:

- **Believed from a trusted signer**, and a pinned pair is never replaced ([Registry entries](#registry-entries), first paragraph; [Trust](#trust), rule 4). A load that does not believe an entry does not record it, and goes on: the entry never refuses a vault signed by someone else, except by the structural check that one signer fingerprint never pairs with two recipients ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 3).
- **The vouching rule**: an entry on another signer's word counts only while its adder is trusted, not removed, has an entry that counts, and is a member of every group that holds the recipient, the deleted groups this machine recorded included. It is worked out from the confirmed entries outward and applied whenever a key is read ([Registry entries](#registry-entries), *The vouching rule*). So the group restriction is judged when the recipient joins a group, when the adder leaves one, and in a merge against the authority ancestor's groups. This closes the round-2 group-join gap for both formats.
- **Dropped entries**: an entry goes when its adder is removed, when its recipient joins a group the adder is not in, when the adder leaves a group the recipient is in, when such a group is deleted, and when the adder's own entry goes, transitively. A dropped entry stays dropped, and the vault that drops it never pins the same pair again: a vouch for that pair takes effect only from a later vault ([Registry entries](#registry-entries), *Dropped entries*). Round 3 proposed letting an eligible group member's entry in the dropping vault re-pin it. 0.15.5 decided against that, and 4.0 follows 0.15.5.
- **Deleted groups**, **merges**, `MURK_TRUSTED_SIGNERS` and grant anchors: as in [Registry entries](#registry-entries) (*Deleted groups* and the list after it). A keyed merge judges each side's signer under the authority ancestor's groups with the entries this machine believes, and an entry it does not believe never makes a side count.
- **What a save writes**: the entries this machine confirmed independently, plus the writer's own, never one it holds on another signer's word ([Registry entries](#registry-entries), second paragraph). A keyed merge writes what a save by the merging machine would write (`vouched_registry`, called from `src/merge.rs`). Both sides' entries are compared only to find a conflict: two different entries for one recipient are a conflict, as for the 3.0 `signers`.
- **Which loads record**: only a current load, `murk trust` and this machine's own save ([What a load records](#what-a-load-records)). A load never makes the first records for a vault or a branch's first mark. So a machine that only reads a vault its own key signed (the same key used on another machine), and never saves it or runs `murk trust` on it, records nothing: there the marks and the epoch check (rule 5) apply only after its first own save or `murk trust`.

These differ from 3.0:

- **Place and names.** The registry is in the header, so it is readable without a key. It shows which members have an entry in this revision, not who vouched for whom. Entries and every trust record name the pair by fingerprints, and `MURK_TRUSTED_SIGNERS` and anchor lines take pair entries.
- **Independent confirmation.** Besides this machine's own key and the vault signer's own pair confirmed by `murk trust`, an entry is independently confirmed when the user checked the full pair out of band in `circle authorize`, `group add --member` or `group confirm` on this machine, or when `circle authorize` chose a new pair from a bundle for a recipient this machine held no entry for (even under `--yes`). The check upgrades an entry this machine holds on another signer's word to independent when the pair is the same. `--yes` never upgrades an entry held on another signer's word: only the interactive check, or `--pair <recipient fingerprint> <signer fingerprint>` naming the pair, does. `murk trust --yes` stays its own decision, as in 3.0.
- **Key bytes for a confirmation.** The trust records hold fingerprints, but a save publishes the 1,312-byte verifying key, so `group confirm` and `group add --member` take it from, in order: the loaded vault's `bindings`, the member's bundle given with `--bundle`, or a revision in git history signed by the member whose signature verifies under that key. Each source must give the pair being confirmed. With none of them, the command refuses: "no copy of X's verifying key is available. Ask X for their key bundle (`murk init --pq` prints it) and pass it with --bundle". A typed `--pair` is the exception: it names the whole pair the trust file records, so with no source the pair is still recorded as confirmed, and murk says that this save cannot publish it; the first later save whose sources give the key bytes publishes it. A `--pair` that contradicts the pair the loaded vault's `bindings` holds for the member refuses.
- **No publish-side group filter.** A save writes every entry its machine confirmed independently, as in 3.0, including an entry for a member of a group the writer is not in. That is intended: every receiver applies the vouching rule, which believes such an entry only from a member of the recipient's groups.
- **A write's records.** Every 4.0 write has this machine's trust file (rule 7 under [Trust in a 4.0 vault](#trust-in-a-40-vault)). It publishes the pairs that file holds as independently confirmed, plus the writer's own, so a write from a fresh trust file publishes only the writer's own entry. 3.0 carries the loaded entries forward when no pin exists; a 4.0 write never republishes an entry it has not judged.
- **Removed pairs.** The pair of a removed member stays recorded, so that old revisions still verify and no other recipient can claim that signer fingerprint ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 3).
- **Signed saves carry the signer's entry.** Every signed save holds its signer's own entry, so a grant load and `murk verify --signature-only` find the verifying key in the vault and check its signer fingerprint against a pair entry. A member's save writes its own entry even when the vault it loaded paired its recipient with another key ([Authorizing a member](#authorizing-a-member), The member's own check).
- **Own removals.** A removal made by this machine's own save is always recorded (rule 8), whether or not the key was in the trusted set. In 3.0 a member whose removal record `murk trust --re-add` cleared on a branch where it did not apply is in neither `trusted` nor `removed`, so this machine's own later revoke of them records nothing, and a stale fork that still lists them loads. 4.0 does not inherit that gap. The 3.0 fix is tracked separately. Rule 12 under [Trust in a 4.0 vault](#trust-in-a-40-vault) keeps it across an interrupted save.

**Re-vouching after a drop.** A voucher who leaves a group drops every entry they vouched for whose recipient is in that group, so each machine that held those entries on their word needs one confirmation per member. `murk group confirm G` shows each member's full pair, asks the user to check it out of band, records each confirmed pair as independent, and saves, so the vault it writes publishes them with no value change. Any later save of that machine publishes them too. From that vault on, other machines believe them on the saver's word. The same holds after `group add --member`: the adder's check makes the pair independent on the adder's machine, the group-add vault drops an entry other machines held on a non-member's word, and the adder's next save (or `group confirm`) re-pins it there. Until then the new member's own signed save is refused on those machines.

**How the round-1 cases are handled.**

- **A non-member of `G` binds a member of `G` to their own key**: the entry does not count under the vouching rule, whether it arrives in their own save, in a keyed merge by a member of `G` (which publishes only its own judged entries), or before its recipient joined `G`. The member's next signed save with that key is refused by rule 4 until `murk trust` confirms the pair.
- **An entry whose authorizer this machine never saw**: an entry that is not believed is not recorded, and the vault still loads when its own signer counts. Only signatures by that member wait for `murk trust`.
- **A removed member authorized again**: their seed gives the same pair, so the pinned pair matches. The re-add follows rule 8: the authorizing machine's own save clears the removal, and other machines need `murk trust --re-add`. A recipient pinned to a wrong signer fingerprint stays refused on that machine, until the vouching rule drops it on a machine that held it on the adder's word, and for good on the adder's own machine, where the way out is a new key ([Authorizing a member](#authorizing-a-member), A wrong pair).
- **`murk trust` and the creator**: `murk trust` confirms only the signer's own pair. Every other entry it records, the creator's included, is on the signer's word.
- **One member authorized on two branches**: both saves write the same pair, so the entries are equal, every machine accepts both, and the merge takes either. Two different verifying keys for one recipient are a conflict.

### Trust in a 4.0 vault

The rules of [Trust](#trust) apply, with keys named by recipient fingerprint, and with these changes:

1. **Unsigned.** An unsigned or stripped 4.0 vault is refused for every key. `murk trust` never re-signs a 4.0 vault: it refuses an unsigned or stripped one with "a post-quantum vault must be signed. Check out a signed revision (`git log -- PATH`) and redo the change". No honest write produces one, because every member can sign.
2. **Registry.** As in [Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault). Rule 4's "an age key's verifying key is derived from its secret" holds for the ML-DSA key.
3. **Signers through recipients.** A vault that pairs one signer fingerprint with two recipients is refused as tampering. A vault whose entry pairs a signer fingerprint that this machine pins for another recipient, a removed one included, is refused as tampering. The trusted set, `removed`, grant anchors and `MURK_TRUSTED_SIGNERS` name recipients, and an anchor or variable entry names the pair.
4. **Order.** A load verifies the signature, then applies the trust rules to the signer, then records the removals the vault carries (rule 8), then judges and records registry entries by the vouching rule, with the groups as pinned before and the vault's groups ([Registry entries](#registry-entries), *Dropped entries*). So a removal in a vault drops the entries of the removed member before any entry they vouched for is judged. The signer is judged before the removals, so a vault that removes the voucher of its own signer loads, and the signer's pair stops counting for every later save.
5. **Epochs.** For `shared` and each group, this machine keeps the epochs it accepted, each with its members hash, a commitment to its key, and whether it is the audience's current epoch (the epoch of the vault this machine accepted last that holds the audience) ([Encodings](#encodings)). A vault whose audience carries an epoch this machine holds with another members hash is refused as tampering. The key commitment is SHA-256 of `murk.epoch.key.v1`, a zero byte, the vault id, the audience (as in the binding), the epoch and the key; every member of the audience computes it from the key it unwraps, so it binds the epoch to the key, not to the wrap's bytes: a wrap of the same key made again (a member re-encrypting the envelope, a merge carrying it) keeps it. A load whose key is outside an audience cannot open that audience's key: it records the epoch with no commitment and compares none, and it cannot read the audience's values either. A record with no commitment never vouches for a key a member opens: on a machine where that record was made (two operator keys on one HOME, the first outside the audience), a member's load treats the epoch's key as a new key, judged by rule 9 (a member of the audience made it), and records its commitment only when the load is accepted; where rule 9 refuses an honest revision (its signer is outside the audience), `murk trust` records it after review. **Design change in this revision:** before it, an epoch was bound to its members hash only. Only a current load, `murk trust` and an own save record epochs. The list grows by one entry for each new key, about 230 bytes each, and nothing prunes it.
6. **Kind.** Vault kinds never switch on a machine in this release. A 2.x or 3.x file at a vault id this machine knows as 4.0 is refused as a downgrade: "P is a 3.x vault, but this machine accepted vault ID as a post-quantum (4.0) vault. Refusing a downgrade". A 4.0 file at a vault id this machine knows as 3.x is refused: "P is a post-quantum (4.0) vault, but this machine accepted vault ID as a 3.x vault. A post-quantum vault is a new vault: create one with `murk init --pq`. This machine's records show the id as 3.x: either the vault really was 3.x here, or its post-quantum trust file was lost or damaged next to an old pin. Delete the pin (F) and run `murk trust` only if you know from another source that this vault id is post-quantum; otherwise deleting it would let a post-quantum file replace a 3.x vault on this machine". `murk trust` refuses both, with the same messages. A vault id is known as 4.0 only on 4.0 evidence for that id: its loss witness, its trust file when that parses and names the id (rule 7), or a pin at the path that names the id with the marker of rule 7 (`ever_trusted` holding a recipient fingerprint, `SHA256:…`). A trust file or a witness that does not parse or names another id is not evidence of kind, and no file for another vault id is. It is known as 3.x when the pin at the path names it without the marker and there is no 4.0 evidence for it, a pin with no key at all (one first written under `MURK_TRUSTED_SIGNERS`) included, so upgrading murk never locks a 3.x vault out. Rule 6 is checked from the header's `version` before anything is decrypted, so its refusals come before any decryption error. When a vault id collision and a kind refusal both apply, the collision refusal is given. **Vault id collisions.** When two vault files in a checkout carry the same vault id, and either file is a 4.0 vault or this machine has 4.0 evidence for the id, every load, write and merge of either file is refused outright, on every path, with no override: "P and OTHER carry the same vault id ID, and one of them is a post-quantum vault. murk cannot tell them apart. Keep one vault file and delete the other; a copy you need as a separate vault must be made with `murk init --pq`". `murk trust` does not accept it, and `murk trust --shares-identity-with` runs only when both files and both paths' records are 3.x. **No retirement for 4.0.** A 4.0 path, and any vault id with 4.0 evidence, ignores the 3.x retirement records: another path's sidecar `identity_siblings` that names it, and any other record of `murk trust --shares-identity-with` made by an older murk. The collision rule above replaces retirement: once the other file is gone, the 4.0 vault loads from its trust file. A grant load reads no trust records and does not look for a second file with its vault id, as in 3.0. **Order of checks.** Rule 6 runs before the loss rule of rule 7, on the kind the evidence gives, 4.0 evidence before a 3.x pin. So a 3.x file at an id with a witness, or at a pin with the marker, and a lost trust file is refused as a downgrade, which `murk trust` never accepts. With no 4.0 evidence and a pin without the marker, the kind is 3.x: a 4.0 file is refused by rule 6, and a 3.x file follows the 3.x rules (rule 7, A 3.x vault and a trust file).
7. **One trust file for each vault id.** For a 4.0 vault, every trust fact this machine keeps is in one trust file, `pq-<vault id>.json` in the pin directory ([Encodings](#encodings)), which murk 0.15.x and earlier never open. Every place of the vault on this machine reads and writes that one file: every path, clone, worktree and git layout of the vault id. The file is found from the vault id in the vault's header, never from the path, so a vault found after `git mv`, `git init --separate-git-dir`, `git worktree add --relative-paths` or `git submodule absorbgitdirs` keeps its records, and a removal recorded at one place applies at every place (rule 10). There is no other copy of the records to choose between, no index and no search. Only a vault id of 32 lowercase hex characters names `pq-` files; a 3.x vault with an id of any other form has none, and because the names are lowercase, a case-insensitive file system maps no two ids to one file. Path-keyed `<hash>.pq.json` files written by development builds before this rule are ignored: the format was never released.
    - **Writing.** Every write of the trust file is one atomic replace under the lock set of [Publication and locks](#publication-and-locks): write a temporary file next to it, fsync it, rename it over the trust file, and fsync the directory. So every crash leaves either the old file or the new one. The file is part of the publication token ([Publication and locks](#publication-and-locks)) and is re-read under the lock.
    - **Every 4.0 write takes the lock.** Every command that writes a 4.0 vault file or its trust file takes the lock set and needs a writable trust file: every save (each write command and the bindings' writes), a revoke, a grant write, a keyed merge, every `murk trust` that writes (a first trust, the recovery below, `--re-add`), and the cleanup of rule 12 done by a later write. A merge without a key is the one exception: it writes only `%A`, records no trust fact and signs nothing, so it compares only `%A` before its rename, takes no lock, and runs where the others are refused ([Merges in a 4.0 vault](#merges-in-a-40-vault), Without a key). Apart from that keyless merge there is no lockless path for 4.0: with no home directory, a read-only pin directory, or `MURK_NO_SIGNER_PIN` set, every other 4.0 write is refused before anything is written: "murk cannot write a post-quantum vault here: C. A post-quantum write needs this machine's trust records. F", where C is the cause and F the fix (set `HOME` to a writable absolute directory, make D writable, or unset `MURK_NO_SIGNER_PIN`). A missing pin, marker or witness next to a valid trust file opens no lockless path either: the write takes the lock set and restores them. Reads keep their rules: a grant load and `murk verify --signature-only` read neither file.
    - **The pin.** For a 4.0 vault murk writes the 3.0 pin only as a marker, in the first pin candidate of the path (the repository identity in git): `vault_id`, and `ever_trusted` holding the recipient fingerprints of the vault it recorded, with every other field empty. It writes no other 3.0 trust file. The pin at the path, the first candidate that exists (as a 3.x read takes it), is 4.0 evidence for the id it names when it holds the marker (rule 6); the marker protects only its own place. It makes murk 0.15.x see that the path holds another kind of vault: 0.15.x cannot load a 4.0 file, and its pin rewrite for this vault id keeps `ever_trusted`. murk reads only the marker back from the pin, never a trust fact.
    - **The loss witness.** `pq-<vault id>.witness` in the pin directory ([Encodings](#encodings)) records that this machine holds 4.0 trust records for the id. It is a file apart from the trust file. The first write of a trust file for the id (`murk init --pq`, a first `murk trust`) writes the witness by atomic replace under the lock set, and fsyncs the directory, before it writes the trust file. Every later write under the lock set writes it again when it is missing. It is read and written as the trust file is (symlinks refused, the strict grammar, mode `0600`). murk never removes it; the recovery below rewrites it when it is unreadable.
    - **Every load mode.** In every 4.0 rule, "no pin" and "no trust records" mean no trust file for this vault id. A valid trust file applies in full in every load mode. Under `MURK_TRUSTED_SIGNERS` the variable names the trusted signers and their pairs, as in 3.0, and every other fact of the trust file (removals, pending removals, kinds, epochs, deleted groups, revoked grants and the pinned pairs that tell a forgery from an untrusted signer) applies as on any keyed load. Such a load writes no trust fact, and the loss rule below applies to it. On a machine with no trust file it writes nothing, not even a marker or a witness, so that it never leaves a pin that reads as 3.x. `murk init --pq` and `murk trust` are not loads: as in 3.0, they make and record this machine's own trust decision with the variable set, which neither refuses them nor changes what they record. As in 3.0, a value that is not of the variable's form still refuses `murk trust`. A keyed load with a trust file it can write takes the lock set and is judged again on the records it reads under the lock, as 3.0 re-assesses every trusted load, also when it records nothing (under the variable, on a detached HEAD or a branch never accepted here, or with nothing new): a refusal there fails the load and prints no value, also one the records under the lock give before the load is judged (a lost trust file, the kind, a vault id collision, a separate vault with this id), whatever the records say afterwards. Such a load also fails, printing no value, when the records cannot be locked, so that it is not judged under the lock: the lock set cannot be taken, or the files it covers move at every attempt. Only a failure to write the trust file or the pin after the load was judged under the lock is a warning. A load on a machine with no trust file, or whose trust file cannot be written (`MURK_NO_SIGNER_PIN`, no usable home, a read-only pin directory), takes no lock, writes no lock file, and is judged once, on the records it read, as 3.0 takes no lock there.
    - **Loss.** The vault is refused when this machine has a reason to expect a trust file for its vault id and it does not give the id's facts: the witness exists, does not parse or names another id, or a pin at the path names the id with the marker, and the trust file is missing; or the trust file does not parse or names another id, whether the witness exists or not. A valid trust file with the witness missing is not a loss: it applies, and the next write restores the witness. The refusal covers keyed loads by an operator key, loads under `MURK_TRUSTED_SIGNERS`, `murk diff`, saves, keyed merges and `murk trust` other than the recovery below, with one message: "this machine's post-quantum trust records for vault ID (F) are missing or cannot be read: E. Nothing was changed. Review the vault and run `murk trust`, which trusts it again from scratch: the removals, confirmations and marks this machine recorded are gone, at every place of this vault". While the witness exists, this refusal holds at every place of the vault id. A marker holds it only at its own place: with the witness and the trust file both deleted, a place without a marker is fresh, and its first trust starts new records for every place. A grant load and `murk verify --signature-only` read no trust file and are not refused. A crash after the witness and before the first trust file leaves this state, and `murk trust` then makes the first trust decision as the recovery.
    - **Recovery.** `murk trust` on the vault, at any place of the vault id, reviews it as on a fresh machine: it shows the vault id, the counter, the signer's full pair and every recipient's full pair, and asks. Before it writes anything, it keeps the old bytes: an unreadable or other-id file is hard-linked (or, where links are not supported, copied and fsynced) to `pq-<vault id>.json.bad-<unix time>`, or, when that name exists, `…bad-<unix time>-<n>` with the smallest `n` from 1 that names no existing file (the link or copy never overwrites), and the directory fsynced. Then it writes the new trust file by atomic replace, from that vault alone, as a first trust decision does (the signer's pair confirmed, the other pairs on the signer's word), and the marker. It writes the witness first when it is missing or unreadable, and never removes it. Until the new file is durable, the witness keeps every load refused, at every place. No recovery reads a fact from an old or partial file, so a removal, a confirmation or a `--re-add` decision is never brought back from a stale copy: an earlier `--re-add` has to be made again with `murk trust --re-add` once the recovery has written the new trust file: in the loss state every `murk trust` but the recovery is refused, `--re-add` included.
    - **A 3.x vault and a trust file.** A 3.x vault is judged by its own pin and sidecar, as in 0.15.x. Of the 4.0 files, only the 4.0 evidence of rule 6 for its own vault id counts, and it refuses the 3.x file as a downgrade. A trust file or a witness for its id that does not parse or names another id is ignored with a warning naming it. No 3.x path (`check_legacy`, the 3.x `murk trust` and its discard of old records, a keyed 3.x merge) reads a trust fact from a 4.0 file, or moves or removes one; it reads the witness and the trust file for its id only to decide the kind.
    - **No pin, or another pin.** The trust file applies with the pin at the path missing, or naming another vault id (an older murk accepted another vault at this path): the trust file decides for its own vault id, and rule 6 is checked first. Every load and write warns while the pin names another vault id, and the next write replaces the marker. When the pin cannot be parsed, the 3.0 error applies ([The pin](#the-pin)), and deleting the pin, as it advises, is safe: every 4.0 fact is in the trust file. With no witness, no trust file for the vault id and no pin with the marker at the path, the machine is fresh for that vault, exactly as a new machine is ([THREAT_MODEL.md](THREAT_MODEL.md#post-quantum-vaults)).
    - **First use at a place.** A place is a repository's common git directory with the vault's path in the work tree, or, outside git, the vault's real absolute path; every worktree of a repository is one place. `places` keeps the 64 places with the highest `seq` ([Encodings](#encodings)); a place dropped from it is new again. At a place the trust file does not list, murk first runs the **lineage check**: the vault file at the path, or one of the first 1,000 revisions of that path in the git history from HEAD (stopping at the first match, each revision read under the history size limit), has a fork fingerprint in `accepted_heads`, the fingerprints of the vaults this machine accepted for the id ([Encodings](#encodings)). Then: The walk runs before the lock set, with the other checks that read git, and its result is used under the set; it is not repeated there. A revision that does not parse as a 4.0 vault (a 3.x revision, a conflicted file) is skipped. A walk that reaches 1,000 revisions or 64 MiB read in total, a revision git cannot read, or the boundary of a shallow or partial clone without a match fails the check. A place that fails it is never listed; a definitive failure is cached in `pq-<vault id>.lineage` in the pin directory ([Encodings](#encodings)), so a load with the same key does not walk again. A failure is definitive only when the walk reached its 1,000-revision or 64 MiB cap, or the root of a complete history (not shallow, not partial), with no match; a failure at a shallow or partial boundary or from a git error is never cached, so `git fetch --unshallow` or a later fetch is seen at the next load. The key is the place, HEAD's commit, the working file's SHA-256 and the SHA-256 of `accepted_heads` in canonical form, so a new accepted head or a recovery invalidates it. Outside git, and in a repository with no commit yet (no HEAD commit to key by), only the working file is checked, and nothing is cached. The cache records only failures, so a planted or stale entry can only make the check fail, and a place decision at a terminal lists the place past it. It holds no trust fact and is written by atomic replace without the lock set, and only where the trust file could be written: never under `MURK_NO_SIGNER_PIN`, with no usable home or with a read-only pin directory. A failed cache write is at most a warning, never a refusal, and writes no lock file.
        - a vault that the records accept and that passes the lineage check loads and is written as at any place, with a notice naming the known places: "P is a new place for vault ID on this machine, which already holds its trust records from Q… (counter N). They apply here: removals, trusted signers and marks recorded at any of these places hold at P, and what P records holds at them. If P is a separate vault, stop and give it its own id with `murk init --pq --from-copy`". Its first write, or load that can record, adds the place to `places` under the lock set;
        - a vault that the records accept but that fails the lineage check loads read-only: every record applies, nothing is recorded, and the notice says so. Every write there needs the place decision;
        - with no valid trust file for the id there is no `places` list, so a first trust and the loss recovery of this rule need no place decision;
        - a vault refused by a check that reads this machine's records (among them a removed key listed or signing, rollback, fork, the counter step, an epoch, an untrusted signer, a signer fingerprint pinned to another recipient (rule 3), the group rule (rule 9) and a revoked-grant tombstone), and every `murk trust` there that would change the records, needs the place decision. A refusal that reads no record (not a recipient, unsigned, the format rules) is given as at any place, with no question.
    - **The place decision.** It is a question asked only at an interactive terminal (`/dev/tty`), never in agent context, under `MURK_STRICT`, with `--yes` or with no terminal; there the command is refused and writes nothing: "P is a new place for vault ID on this machine, and R. Nothing was changed. Run murk at a terminal to say whether P is the same vault as the one known at Q…". The question shows the known places (those that no longer exist marked "missing"), the counter, the branch marks and, for a refusal, its reason, and asks whether P is the same vault or a different vault that carries the same id.
        - **Same vault:** murk shows every change the command would make to the records, which hold at every place, lists P in `places` under the lock set, and judges the vault again as at a listed place. The question is asked outside the lock set; under the set murk reads the records again, and when a fact the question showed changed since (not only `seq` or another place's entry) it refuses and writes nothing ("the trust records for vault ID changed while you were deciding; run the command again"). On a busy machine a retry is expected. A refusal then stands with its usual way forward. When the missing revision cannot be pulled (it was saved at a place that is gone, or never pushed), that way is the ordinary `murk trust` review at P, which accepts the vault and lowers the branch's shared mark (outside git, the overall mark), naming the other places.
        - **Different vault:** nothing is written, and the command is refused: "P is a separate vault that carries the id of a vault this machine already knows (at Q…). Give it its own id with `murk init --pq --from-copy`". The trust file stays byte for byte unchanged.
    - **Giving a copy its own id.** `murk init --pq --from-copy` at P makes P, a 4.0 vault, a new 4.0 vault; a 3.x P is refused (its recipients are not post-quantum keys; a post-quantum vault is made with `murk init --pq`). It runs with the gates of the place decision, and with an operator key that is a recipient of P and opens every audience of P; otherwise it refuses, naming each audience it cannot open and a member to ask.
        - **The old id's records.** It reads the old id's `removed`, `pending_removals` (a pending removal counts as committed, rule 12), `revoked_grants_seen`, `grants` and `revoked_grants` read-only, under no lock: they only narrow what it copies, and it records nothing from them. It refuses when P lists as a recipient, or was signed by, a key that these records name as removed or pending removal, unless the command names that key with `--re-add K`, which carries the same consent as `murk trust --re-add` and is shown in the review: "P lists K, which this machine recorded as removed from vault ID. A copy does not lift a removal: name it with --re-add K to keep K in the new vault, or remove K from the copy first". A key that P holds as an agent grant (it has an `agents` record in P) is dropped with its grant, as every grant is (below), and the review lists it. It refuses, with no override, only when P still lists a key that P's `revoked_grants` tombstones, or lists as a plain recipient (no `agents` record) a key that the old records hold as a grant or a tombstoned grant: a grant key reused as a member. In the loss state of the old id it refuses, as every `murk trust` but the recovery does, since there are no records to narrow with: "this machine's trust records for vault ID are missing or cannot be read, so murk cannot check P against them. Run `murk trust` at a place of vault ID to recover them, then run `murk init --pq --from-copy` here again". `--re-add K` here changes nothing in the old id's records, where K stays removed; it only lets the new vault list K. It refuses rather than drop a removed member because dropping would re-key the copy without a member and lose that member's private values without anyone deciding it; one rule, the same as rule 10's, is also the simpler one to test.
        - **Review.** It reviews P as a first `murk trust` on a fresh machine does (vault id, counter, the signer's full pair and every recipient's full pair, the signature checked under P's own `bindings`), shows each key the old records name with what they record about it, lists the grants it drops, says that other members' private values and grant copies are not carried, and that other members cannot sign a save that loads until `circle authorize` with their bundle or a `murk trust` pairs them, and asks.
        - **What it writes.** On a yes it writes a vault with a new random vault id: the same recipients, groups and schema, every `shared` and group value with its `revoked_at` marks, and the operator's own private values; a new key for every audience, generation 1, signed by this operator. Other members' private values and every grant and grant copy are not carried (they cannot be opened), and `agents` and `revoked_grants` are empty: grants are minted again. `bindings` holds the operator's own entry and each pair the person confirmed in this review (the signer's pair, and any other pair confirmed by comparing it), each with `added_by` `null`; a write never publishes a pair it has not judged ([Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault)), so other members stay recipients without an entry until `circle authorize` with their bundle.
        - **Order.** Under the vault lock and the lock set of the new id (the new id lock and P's pin candidates), it writes the new id's witness, then its trust file as a first trust does, then renames the vault into place only when the file at P still has the bytes it reviewed, else refuses, leaving only the new id's witness and trust file written, then replaces P's marker with one for the new id. After a stop between the rename and the marker, the warning about a pin naming another vault id is expected until the next write. A stop before the rename leaves P unchanged and the new id with records but no vault, which nothing reads. It takes no lock of the old id and writes none of its files. Other machines see a new vault and trust it with `murk trust`. Other branches of the copy still carry the old id: a merge of one of them with P is a merge of different vaults and writes nothing.
    - **Marks across places.** Branch marks are kept by branch name for the vault id, so every place applies them. A place on a branch that has a mark gets that mark: a stale clone below it is refused as rolled back, and one at its generation with another vault as a fork. A branch with no mark and a detached HEAD keep a floor of zero, at a new place as at an old one: rule 10, the counter step above the overall mark, epochs and the signer rules still apply there, but a stale clone on such a branch that lists no removed key is not refused for its age. No floor is added at a place's first use. Sharing by name has two further effects: a branch of another clone with the same name but other content shares the mark, so its next-state load records as removed the members that the other clone's branch of that name listed at its mark (`members_at_mark`), and those removals then hold at every place; and `murk trust` on that branch lowers the shared mark. Outside git the overall mark is the highest mark accepted at any place of the vault id, and a `murk trust` outside git lowers it for every place.
    - **Changes reach every place.** `murk trust` (including `--re-add` and the recovery) and `circle authorize` name the other places in `places` whose records they change, in their review before they ask, and in their output: "this changes the trust records of vault ID at every place on this machine: Q…".
    - **The limit of the lineage check.** A copy that shares history with a vault this machine accepted (a fork of the repository used as a separate vault), or one that diverges after its place is listed, is taken for the same vault. Its loads and writes then change the records of every place: its signers and members become trusted for the id, members of the other vault that it does not list are recorded as removed until `murk trust --re-add`, and the branch marks move. The way out is `murk init --pq --from-copy` at the copy, before or after.
    - **No path sharing for 4.0.** `murk trust --shares-identity-with` never runs for a 4.0 vault or a vault id with 4.0 evidence, and a vault id shared with such a file in one checkout is refused outright (rule 6): "`--shares-identity-with` is not available for post-quantum vaults. Keep one vault file, delete the copy, then review the kept one with `murk trust`".

8. **Trusted-signer entries.** `MURK_TRUSTED_SIGNERS` and anchor lines take pair entries (`pq SHA256:<recipient> SHA256:<signer>`). `murk trust --print-key` prints the pair entry of the current key.
9. **A group deleted by a non-member.** A vault in which a non-member of a group deletes it, while a member of the group is still a recipient, is refused, and so is a keyed merge whose result deletes it, unless a member of the group as recorded here made the deletion (rule 10, Removal from a group: a keyed merge judges its result's groups). A deletion of a group with no member left who is a recipient (an `--allow-orphan` revoke) loads without review, as in 3.0. The check applies on a keyed load with this machine's trust records, and in a keyed merge. A load with no trust file for this vault id (under `MURK_TRUSTED_SIGNERS` on a fresh machine) and a grant load have no earlier groups to compare, so they do not apply it, as in 3.0. With a trust file, a load under the variable applies it. `murk trust` accepts such a vault after showing the deleted group, who deleted it, the revoked member, and the schema entries the deletion marked `revoked_at`. When git holds the revision this machine accepted at the branch's mark (found by its fork fingerprint) and it verifies, `murk trust` also lists the group's values in that revision next to the markers. Otherwise it says that no earlier list of the group's values is available. The way out the refusal names is either: a member of the group deletes it instead, or a user here reviews it and runs `murk trust`. A local `murk trust` does not change a keyed merge's judgement against a common ancestor that still holds the group, and a branch that diverged before the revoke no longer loads on a machine that recorded it (rule 10). The resolution is salvage: `murk salvage` the diverged branch's revision, then redo its changes on a current branch with `murk add` ([Salvaging a revision from before a revoke](#salvaging-a-revision-from-before-a-revoke)). Round 4 found that an exception conditioned on `revoked_at` cannot be checked: the pin and the sidecar hold no list of a group's values, and outside git there is no earlier revision to compare. Removing the exception keeps rule 7 sound and leaves the emergency path (`--delete-groups`) to a human review on each machine. murk records the deleted group in `deleted_groups` when it is accepted, as for any deletion. **A new key for a group** is a change to the group too. A key for G is new unless it is the key of G's current epoch as this machine accepted it, or, on a branch, the key G had in the vault accepted at that branch's mark (`epochs_at_mark`), with the same key commitment (rule 5): another epoch, an epoch G had before, another key under an epoch this machine accepted (its key commitment differs), and a key this machine recorded with no commitment, judged by a member, are all new keys. A vault that carries a new key for G is refused unless its signer is a member of G before and after the change, as this machine records G (on a load and a save, the recorded groups; in a keyed merge, the input that made the result's new key, as rule 10's keyed-merge judgement says, and the merging key for a fresh key it makes), and is not recorded as removed from G (rule 10, Removal from a group). murk itself makes a group's key only as one of its members (Envelopes). Whoever makes a group's key can read every value stored in the group after it, so a new key from anyone outside G is refused, whether or not G's members change, and whatever epoch id it carries. The same holds for `shared`: a new key for it is made only by a member of the vault as recorded here. A key under an epoch this machine accepted with another key is judged where it appears: in a loaded or saved vault, and in a keyed merge's ancestor, ours and theirs before the merge, by the signer of the revision that carries it. A machine outside G cannot open G's key, so it compares no commitment for G (rule 5). **Design change in this revision:** before it, a new key was told only by its epoch id, and every epoch the group ever had counted as known. A group a vault deletes and creates again is judged as rule 7 judges it.
10. **Removals apply on every branch.** This differs from 3.0's rule 8, which stays as it is for 3.x vaults. When this machine records a key as removed from a 4.0 vault (its own save, or an accepted vault that drops it), the trust file keeps one removal record for the key, and on this machine:
    - a vault that lists the key is refused on every branch ("P lists K, which this machine recorded as removed from this vault (this holds at every place of the vault on this machine: Q…). Merge the branch that removed K (the merge driver removes K and re-encrypts), or re-add K on purpose with `murk circle authorize` or `murk trust --re-add K`. To read this revision's values, use `murk salvage`"), a detached HEAD and outside git, whatever branch the removal was recorded on, at any generation, and whatever the branch's history or marks;
    - a vault signed by the key is refused everywhere;
    - no 4.0 save writes a vault that lists the key, except this machine's own `circle authorize` of it, which re-adds it.

    Only a deliberate re-add lifts it: this machine's own `circle authorize` of the key, or `murk trust --re-add KEY`. A branch made before the removal therefore loads and saves on this machine only after it merges the branch that holds the removal (the keyed merge removes the key and re-encrypts, [Merges in a 4.0 vault](#merges-in-a-40-vault)). That is the cost; the reason is that nothing written on a stale branch then reaches the removed member. 3.0's per-branch scope (`removed_on`, `removed_at_commit`, the exempt places of rule 8 and its history walk) does not apply to 4.0, and a pending removal of a key already recorded as removed changes nothing. A removal that a next-state load of a branch this machine accepted before records ([What a load records](#what-a-load-records)) is such a record too, so it then applies on every branch, main included. `murk diff` of a revision that lists or was signed by a removed key decrypts nothing of it. When that revision, judged from its header ([Salvaging a revision from before a revoke](#salvaging-a-revision-from-before-a-revoke), The header diff), lists or was signed by a removed key and the other side is the vault this machine currently accepts, `murk diff REF` shows a header-level view only, checked against REF's signature and attributed as [Salvaging a revision from before a revoke](#salvaging-a-revision-from-before-a-revoke) (The header diff) states. For a signer that is the removed member, under their verified retained pair, the view is labelled "signed by the removed member R". Its labels and their order are those of The header diff. The view shows: recipients with the removed key named, the schema, and which value slots changed, compared by ciphertext, under the label "REF lists a removed member". It opens nothing of `REF`, neither its meta nor any value, so groups, grants and names of `REF` are not shown; this is the review after pulling a revoke (`murk diff ORIG_HEAD`). Otherwise it is refused and names `murk salvage`, the reviewed way to read such a revision's values.

    **Removal from a group.** The same holds at group level. When this machine records a key K as removed from a group G of a 4.0 vault while K stays a member of the vault (its own save that takes K out of G, `group rm G --member K`; an accepted vault, current or its branch's next state, whose G no longer holds K while the vault still lists K, measured on a branch this machine accepted from the groups of the vault accepted at that branch's mark (`groups_at_mark`) and elsewhere from the recorded groups; a keyed merge whose result's G no longer holds a K its ancestor's G held while the result still lists K), the trust file keeps one record for the pair (G, K) in `group_removals`, and on this machine:
    - a vault whose G holds K is refused on every branch, a detached HEAD and outside git, at any generation ("P gives K the key of group G, but this machine recorded K as removed from G. Merge the branch that removed K from G (the merge driver re-encrypts the group without K), or add K to G again on purpose with `murk group add G --member K` or `murk trust --re-add K`. To read this revision's values, use `murk salvage`"), so no save writes a vault that gives K the key of G;
    - a keyed merge side whose G holds K is accepted only when the authority ancestor's G held K too (a branch made before the removal), and the result never gives K the key of G: the merge takes the removal side's rotated epoch and re-seals the other side's values of G with `revoked_at`, as for a removal from the vault;
    - a keyed merge judges its result's groups against this machine's records: every difference between them (a key put in or taken out of a group, a group created or deleted, a new key for a group) traces to an input that made it, and that input's signer is a member of the group as recorded here and not recorded as removed from it (a new group: a member of the group it made). The ancestor, ours and theirs are judged alike: an input made a change when the ancestor has it (the sides carry it from there), else when a side has it, and a new key that no input holds is the merging key's. A key this machine recorded as removed is carried, not judged, and so are a member who left the vault and a group with no member left who is a recipient, as in rule 7. A merge whose result fails is refused ("the merged vault would … a change … made, and no signer of it is a member of group G on this machine …"): load the branch that made the change first, or keep one side. With no trust records, each side's change from the ancestor's groups is judged as a load judges it.

    Only a deliberate re-add lifts it: this machine's own save that puts K in G again (`group add G --member K`), or `murk trust --re-add K`, which lifts K's removal from the vault and its removal from each group the reviewed vault gives K the key of; a removal from a group that vault does not give K stays. A removal from the vault covers every group, so it needs no group record. Nothing else lifts a record: not K leaving the vault, and not G being deleted, so a vault that makes G again with K in it is refused too. Its pending form and its crash behaviour are those of rule 12.

    **V7. A replaced epoch makes no change.** In the keyed merge's judgement of its result's groups (the third item above), an input's change to G counts only when its epoch of G is not one that this machine recorded as replaced (`epochs[].replaced`, [Encodings](#encodings)): an epoch that a branch's mark held and that a later recording on that same branch replaced with another epoch of G, or with a vault without G. Such an input carries a state of G that this machine saw superseded, so its change is a conflict, whoever signed it: "the merge would bring back group G as it was at epoch E, which this machine saw replaced on branch X. Merge the branch that replaced it first, or make the change again on top of it". This is the 4.0 form of the 3.x bound, which credits a side's group change only when the side is numbered after this machine's last change to that group (`groups_changed_at`, [Keyed merge](#keyed-merge)). 4.0 does not take the counter form. Each machine numbers its saves past its own marks, so the counter does not show which of two changes came first, and the counter form would make a conflict of case (c) of [Merges in a 4.0 vault](#merges-in-a-40-vault) (two branches each change a group on machines with different counters), which 4.0 merges with a fresh key. An epoch is made once, and this machine records when one of its branches replaces it, so V7 refuses exactly the group states this machine saw superseded. A member put back in a group needs no V7: the group removal records refuse it. Limit: a change on a branch this machine never loaded is credited to its member signer whatever its number, because murk cannot tell an abandoned change from a concurrent one. The flag is set by a current load, `murk trust` and an own save, as marks are, and nothing sets it back.
11. **Re-admitting a revoked grant.** `murk trust --re-add` of a revoked grant ([Trust](#trust), rule 10) records the re-admission on this machine and re-signs nothing. The next save or keyed merge writes `revoked_grants` without the re-admitted ids. It never clears another id and never makes the key an operator.
12. **Own removals.** A removal made by this machine's own save is recorded in `removed`, whether or not the key was in the trusted set ([Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault)), and no interruption of the save loses it. Like every 4.0 write, it needs the lock set and a writable trust file, and is refused before anything is written without them (rule 7). A removal from a group (rule 10, Removal from a group) follows the same steps, with its pending record (the group, the key, the generation and the vault's path) in `pending_group_removals`, and everything this rule says of a pending removal holds for it. Under the lock set, the publish step of a save that removes a key:
    1. writes the trust file with a **pending removal** (the key, the generation and the vault's path), one atomic replace;
    2. renames the vault file into place;
    3. writes the trust file with the removal committed (in `removed`, with the save's pairs, epochs and marks) and the pending record gone, one atomic replace;
    4. writes the pin marker, when it changed.

    Only the running save may discard its own pending removal, and only when it sees its own rename (step 2) fail and is still running. A pending removal left by a save that stopped before it saw the outcome of its rename counts, whether or not the rename happened. **A pending removal counts as a committed removal on every read**: every load, merge, `murk trust` and `murk diff`, in any worktree, under `MURK_NO_SIGNER_PIN`, with a read-only home or pin directory, judges the key as recorded in `removed` (rule 10 and every other rule), whatever the vault file at its path holds now: missing, unreadable, the new vault, the old vault's bytes (restored by `git restore` or a checkout), or another revision. murk never infers from the bytes at the path that a rename did not happen. Writing the record as committed and clearing the pending entry is only cleanup, done by the next write that holds the lock set, from the record alone (never pairs or epochs from the file at the path). A read never writes it and never refuses because it cannot. While the trust file holds a pending removal, a load is judged under the lock as any load is and records nothing, so the trust file stays as the stopped save left it until the next write. Such a removal fails closed when the rename did not happen, and `murk trust --re-add` clears it. Each crash leaves the old or the new trust file:
    - before step 1: nothing written;
    - after step 1, before step 2: a pending record and the old vault file; every read applies the removal, and the next write records it (it stands until `murk trust --re-add`);
    - after step 2, before step 3: the new vault file and a pending record; every read applies the removal, so a stale fork that lists the key is refused on every branch from the first load on, also when the old bytes were restored at the path in between;
    - after step 3: the removal is recorded; a stale marker is rewritten by the next write.

13. **Counter limit.** A 4.0 vault whose trust file holds an overall mark of 2^53 − 1 (a vault at exactly that counter was accepted, rule 9 under [Trust](#trust)) can no longer be saved or merged with a key on this machine: every save is numbered past that mark. There is no 4.0 reset of the marks. Restoring an earlier revision and running `murk trust` lowers only the branch's mark in the trust file, as in 3.0, and deleting the pin, the witness or the trust file does not help: what is left keeps the vault refused, and with all of them gone (`pq-<vault id>.json`, `pq-<vault id>.witness` and every `<hash>.json` with the marker, in the pin directory) the machine is fresh and loses everything the trust file held: its removals and pending removals, the pairs it confirmed, its marks, its revoked-grant and deleted-group records, and its `--re-add` decisions. The way out is a new vault: `murk init --pq --vault NEW`, authorize the members again with their bundles, add every value again, and retire the old file. That costs a new vault id, new member enrollment and the re-entry of every value, and the old vault's history stays as it was. murk never writes a vault at 2^53 − 1 itself (rule 9), so only a vault from elsewhere reaches this state, and `murk trust` warns before it accepts a 4.0 vault at that counter that this machine will not be able to write it again.
14. **Values this machine accepted.** This is the 4.0 form of the 3.x value record ([Trust](#trust), rule 7, Group values and Replaced values). It judges the values of each group that the loading key is a member of, as recorded here (rule 9, G1 to G9), and the loading key's own private values. `shared` and the meta need it not: any member writes them. A grant only reads.
    - **The record.** For each branch with a mark, `values_at_mark` keeps, for each audience it judges, each value of the vault accepted at that mark: its name, its write number (V1) and a digest of its stored blob ([Encodings](#encodings)). A name that a later recording at that mark no longer holds stays as a **gone** entry, with the write number of its last value: at most 256 gone entries for each audience and branch, the lowest write number dropped first. A name past that bound is judged as any new name. `values` keeps, for each name, the highest write number accepted at any branch or place, with its digest, and no gone entry. Only a current load, `murk trust` and an own save record, as for marks, and each replaces the branch's record with what it accepted. A recording judges and records only the audiences its key opens. It leaves the records of every other audience as they are, so two operator keys on one machine keep their own. A rotation re-seals every value of its audience under its own write number, so the record needs no epoch and holds across epochs. It costs about 70 bytes for each judged value and each branch with a mark.
    - **V3. No earlier value comes back.** A load and a save on a branch with a mark, and every load and save outside git, refuse a vault in which a value they judge has a write number below the recorded one for its name, or at or below that of a gone entry, whoever signed the vault: "secret K (group G) holds a value written at generation N, older than the value this machine accepted at generation M on branch X: an earlier value was put back. Review it with `murk diff`, then run `murk trust` to accept it". For a private value, the message says "your private value of K". On a branch with no mark of its own and on a detached HEAD, V3 does not apply, because that branch's own state may be older than what other branches replaced (a branch cut before a change, say); V4 judges it against `values`. This is the 4.0 form of 3.x's replaced digests, with no list of replaced values: the write number orders them.
    - **V4. Only a member changes a group's values.** A value of group G that differs from the record (another blob or write number, a new name, or a name that is gone), at the branch's mark or else in `values`, is accepted only when the vault's signer is a member of G as recorded here (rule 9, G1 to G9). A value that is gone is also accepted when G has no member who is a recipient. Otherwise: "the values of group G changed (K1, K2) in a vault signed by S, who is not a member of G on this machine. Review it with `murk diff`, then run `murk trust` to accept it". The refusal names keys only, never a value. A member's own private value needs no signer check: its owner tag proves its writer (V2). One that is gone needs nothing, because the group or `shared` value applies.
    - **V5. Merges.** A keyed merge judges the groups its key is a member of and its own private values, in its result, against ours' branch record (with no mark of its own, and outside git, against `values`). A value of the result whose write number is below the recorded one, or at or below a gone entry's, is a conflict unless it is ours' own value: "the merge would put back an earlier value of K (group G, written at generation N; this machine accepted generation M)". Each value of G that differs from ours' must trace to an input that holds it and whose signer is a member of G as recorded here, judged as the judgement of rule 10 above traces a group change; otherwise it is a conflict: "the merge changes the values of group G (K) and no input that holds the change is signed by a member of G on this machine". The way out: take the newer value, or load that branch first and accept it there with `murk trust`. A merge without a key, and a keyed merge whose key is outside G, judge nothing of G: they carry its blobs, and each member's load judges the result.
    - **V6. Review.** `murk trust` accepts a vault refused by V3 or V4 after it shows each changed name, its audience, the vault's write number and the recorded one, and the signer, never a value. It then records the vault's values as the branch's record, as every recording does. `murk diff` shows the same lines. A `murk trust` that lowers a branch's mark replaces that branch's value record too.
    - **The cost.** As in 3.x, a vault that a non-member signed on top of a member's change to a group value is refused on a member's machine that has not yet accepted the change, once for each such change on each such machine. The way out is `murk trust` there after `murk diff`, or a later save by a member of the group, whose vault then carries the change under a member's signature. `murk trust` re-signs no 4.0 vault, so a review on one machine does not settle the others. A `git revert` of a value change puts an earlier value back and is refused on every machine that accepted the change, until `murk trust`. Writing the old value again with `murk add` gives it a new write number and loads everywhere. A keyed merge, on a branch with no mark of its own, of two branches cut before a change that this machine accepted on a third branch can be a conflict for that value. A history load on such a branch, or at a detached HEAD, of an old revision that a non-member signed is refused while its group values differ from `values`, as in 3.x.
    - **Limits.** A machine judges only what it accepted. A fresh clone, a machine whose trust file was lost, and a branch with no mark here accept an earlier value in a vault that a member of its group signed. Any trusted member can delete another member's private value. These hold in 3.x too.

### Agent grants in a 4.0 vault

A grant's key is a fresh post-quantum age key. Its record (`agents[<grant fingerprint>]`) and each `scoped` copy are direct seals to the grant's key, the record with slot kind grant record. The grant has no stanza in any wrap, so it never opens the meta or any other audience. Any operator who changes a value in the grant's scope refreshes the grant's copy with the grant's public key, as in 3.0 (`resync_grant_private`), and cannot read any other ciphertext written to the grant.

The key file has one anchor line per trusted signer, as a pair entry, then the grant id, the expiry and the key:

```
# murk-trusted-signer: pq SHA256:<recipient> SHA256:<signer>
# murk-grant-id: <grant name>
# murk-grant-expires: <RFC 3339 UTC>
AGE-SECRET-KEY-PQ-1…
```

As in 3.0, the anchor holds the pairs of every trusted signer this machine believes, plus the minting key, and the grant's `anchors` records them. Removing a recipient revokes every grant whose anchors name them, and every grant whose anchors name a pair this machine held on their word ([Revoking a recipient revokes the grants that trust it](#revoking-a-recipient-revokes-the-grants-that-trust-it)). A grant load runs the steps of [A grant load](#a-grant-load) with these checks in step 2: `sig.signer` is a recipient fingerprint in the anchor, the vault's `bindings` entry for it has the anchor's signer fingerprint, and the signature verifies under that key. In steps 3 and 4 the grant decrypts its record and its copies, and refuses any whose binding names another vault, recipient, slot or secret name. A grant is still read-only, and revoking a recipient still revokes every grant whose anchors name that recipient.

### Merges in a 4.0 vault

The rules of [Merge](#merge) apply. A side, ancestor or result of another kind than 4.0, when another input is 4.0, is refused like an input of another vault.

**Format 3.0 today.** A removal of a vault member on one branch and a new secret on the other is handled this way:

- `merge_recipients` reports the one-sided removal as a conflict ("removed on one side but not the other") and keeps the removed key in the result.
- `merge_secrets_with_reencrypted_side` takes the re-encrypted side as the base and inserts the other side's new secret as it is, so it is still encrypted to the removed member.
- `regenerate_meta` stops at the first conflict: no new MAC and no signature. The driver exits 1 and writes the conflicted file with ours' meta, which does not load. With no key, the merge is the same and the conflicted file does not load either.
- A group member removed on one side and a group value added on the other is not a conflict at the member level: `merge_groups` takes the removal. Then `check_grouped_ciphertexts` finds the value encrypted to the removed member, reports a conflict and drops it from the written file.

So a 3.0 merge never signs a result that gives a removed member a new value, but its conflicted file can still hold one. A one-sided group addition with a new group value on the other side merges cleanly when a member of the group signed each side (the keyed merge checks of [Trust](#trust), rule 7, Group values and Membership changes this machine accepted), and the added member cannot read that value until it is written again.

**Format 4.0.** Direct seals (private values, grant copies and records) have no epoch and merge by ciphertext, as in 3.0. `bindings` merge as in [Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault). For `shared` and each group, the merged epoch is:

- neither side rotated: the ancestor's epoch,
- one side rotated: that side's epoch,
- both sides rotated: a fresh key and epoch, made by a keyed merge for the merged member set. A merge never reuses either side's key.

A keyed merge makes a fresh key only when the merging key is in the merged audience and can open the ancestor's epoch and both sides' epochs. Otherwise the audience is a conflict. A group that both sides created independently (absent in the ancestor) is always a conflict.

| Case | Keyed merge | Merge without a key | No driver (a server-side merge) |
| ---- | ----------- | ------------------- | ------------------------------- |
| (a) Both sides change values in one audience, no membership change, including the first values of a group the ancestor already had | Clean, as in 3.0: one epoch, values merged slot by slot by ciphertext, then signed. | Exits 1: the result's signed view differs from ours'. | Text conflict, or a file whose signature fails. Never served. |
| (b) One side rotates the audience, the other adds or changes values under the old epoch | Each value is first compared three ways, by plaintext under each epoch: a value changed on both sides, or changed on one and deleted on the other, is a conflict. A value changed only on the old-epoch side is re-sealed under the new epoch, when the merging key opens both epochs and the old-epoch side did not change the audience's members itself. When the rotation removed a member, the re-sealed value gets `revoked_at`, because the removed member could read it on that branch. When the old-epoch side changed the members too, it is case (c). | Exits 1. | As (a). |
| (c) Both sides rotate the same audience | A fresh key and epoch for the merged members, under the condition above. Values both sides kept are compared by plaintext, as for `rekeyed` secrets in 3.0. A value changed on one side takes that side, and a value changed differently on both is a conflict. | Exits 1. | As (a). |

**Removed members in a 4.0 merge.** 3.0 makes a one-sided recipient removal a conflict. A 4.0 keyed merge takes it when the other side left that recipient as the ancestor had it: the result does not list the key, each audience that held it takes the revoke side's already-rotated epoch (the epoch rule above: one side rotated), and the other side's values for that audience are re-sealed under it as in case (b), with `revoked_at`. A fresh key is made only when both sides rotated an audience (case (c)). So a merging key that is not in a group the revoke rotated, and that the stale side did not touch, still merges cleanly: that group is carried from the revoke side as it is. A merge whose result changes the members of a group the merging key is not in is refused even when a member of that group made the change, because the merged vault is signed by the merging key and every machine judges it as that signer's change: the refusal says to ask a member of the group to make the merge, or, when this machine records the branch that made the change, to load that branch first (the merge then no longer changes the group here). Merging a branch made before a revoke with the branch that holds the revoke is therefore clean when the stale branch did not change the member list itself (it may have changed values, groups' values and schema). On the stale side, a private value of the removed key and a grant record or copy for a grant the revoke revoked have no place in the result: each is dropped from the file and named as a conflict, never dropped silently. The merge is a conflict too when the stale branch also added or removed a recipient, or changed a group the removal touched. A side that lists a key this machine recorded as removed is accepted as a merge input only when the authority ancestor lists it too, and the result never lists it (rule 10). A side signed by the removed key is refused, and an ancestor signed by it is not an authority, as in 3.0. For a side or ancestor signed by the removed key, and for every conflict above, in either merge direction, the resolution is to keep the branch that holds the revoke, `murk salvage` the stale revision, and add its values again on the current branch ([Salvaging a revision from before a revoke](#salvaging-a-revision-from-before-a-revoke)). A keyed merge that drops a member records that removal on this machine under the pin lock, in the steps of rule 12 (the pending removal before the rename, committed after it), and so does one that takes a key out of a group while the key stays a member (rule 10, Removal from a group), together with the revoked-grant ids it writes; it records nothing else, no mark, epoch, group or pair, as a merge writes no pin, and the next load records the result. So a merge that git does not keep (`git merge --abort`) leaves no mark that refuses the branch's own vault as rolled back. A removal the merge recorded stays, as every removal does: when ours still lists or gives the removed key, ours is refused after the abort as any stale revision is, until it merges the removal.

**Merged audiences.** A keyed merge seals every value under the merged membership of its audience, as a save after the membership change would. A member added on one side therefore reads the values the other side wrote, as a 3.0 `group add` re-encrypts current values for them. A value carried from a side whose audience held a member that the merged audience does not hold gets `revoked_at` in the result: that member could read it on that branch. A keyed merge also judges the values of the groups its key is in and its own private values (rule 14, V5), and an input's group change from an epoch this machine recorded as replaced is a conflict (rule 10, V7).

**Conflicted files.** A keyed merge with a conflict makes no fresh key and signs nothing, and exits 1. Its file is ours with the merged changes the conflict lets through: ours' envelopes, every value under ours' current epoch for its audience, and ours' signature. A value that is not under that epoch is dropped from the file. The conflict, printed by the driver on stderr as in 3.0, names the secret and the side, and says how to recover it: check out that side, read the value, and `murk add` it again after the merge; when that side lists or was signed by a key this machine recorded as removed, read it with `murk salvage` instead. Whether the file loads depends on its signed view, not its bytes. When its signed view differs from ours', ours' signature does not verify over it and it does not load. When nothing of theirs got through, its signed view is ours', and the driver writes ours' bytes unchanged, so it loads as ours: the merge kept ours, and the exit status and message say that theirs was not merged. When ours is the branch that had not seen a removal, its values stay under an epoch the removed member holds, as they were on that branch.

**Without a key.** A 4.0 merge without a key exits 0 only when the result's signed view is ours', and theirs' signed view equals the ancestor's or ours'; it then writes ours' bytes unchanged. Any other case, including a difference in `bindings`, `envelopes` or `agents`, exits 1. Its file is judged as a keyed conflicted file is: when its signed view differs from ours', ours' signature does not verify over it and it does not load; when nothing of theirs got through, it is ours' bytes and loads as ours. It takes no lock and needs no trust file, so it also runs under `MURK_NO_SIGNER_PIN` or with no writable home directory ([Trust in a 4.0 vault](#trust-in-a-40-vault), rule 7). The keyless driver judges kinds from the headers only: an input set that mixes a 4.0 file with a 2.x or 3.x file exits 1 with conflict markers that name both kinds: `<<<<<<< ours (post-quantum vault, format 4.0)` and `>>>>>>> theirs (vault format 3.0)`, each with the side's `version`, and `||||||| base (vault format …)` naming the ancestor's kind, so a merge of two 3.x sides over a 4.0 ancestor names it. It reads no trust file, so a merge of three 3.x files at a vault id this machine knows as 4.0 is not detected by it; the next load refuses the result (rule 6).

These rules give the required results:

- **No new value for a removed member.** A merged epoch's members are the merged members of the audience. A stale side's value from an epoch whose audience held a removed member is re-sealed under the merged epoch and marked `revoked_at` in the clean case, and is a named conflict otherwise; it is never dropped silently. A fresh epoch is wrapped only to the merged members.
- **No silent loss.** Every dropped value is a named conflict, and a merge with a conflict exits 1 and signs nothing.
- **No stale epoch as current.** No written result holds a value under another epoch than its audience's, and a load refuses one ([Load-time validation](#load-time-validation-1)).

Compared with 3.0, cases (a) and (c) and the vault-member case of (b) have the same outcome. Three differ. No clean 4.0 result holds a value under an epoch the merge removed a member from. A one-sided group addition with a value change on the other side is clean only when the merging key can re-seal the value, and a conflict otherwise, where 3.0 merged it and left the added member unable to read it. A clean keyed merge seals every value to the merged audience.

### Salvaging a revision from before a revoke

`murk salvage REV [--vault P] [--json] [--pair <recipient fingerprint> <signer fingerprint>]` shows the values of a vault revision that this machine will not load because it lists or was signed by a key recorded as removed (rule 10 under [Trust in a 4.0 vault](#trust-in-a-40-vault)), so that the user can add them again on a current branch. `REV` is a git revision, resolved once to a commit id; the vault file is read at `P` (default `.murk`) in that commit. It is the stated resolution for every 4.0 path that a revoke blocks: a branch or common ancestor signed by the removed key, a diverged branch whose emergency group deletion cannot be redone, and a conflicted merge of a branch from before the revoke, in either merge direction.

**Preconditions.** Salvage runs only in a git checkout (outside git it refuses: there is no revision to name), only with an operator key that opens the current vault's meta (a grant key is refused before any slot is opened), only where this machine's trust file is readable (not in the loss state of rule 7), only when the current vault at `P` would load normally for this operator key under that trust file (every load check, rule 10 included; opening a stale revision's meta is not enough). Salvage runs those checks read-only: it commits none of a load's updates, so it records no epoch, removal, pending-removal completion, fork fingerprint or mark, and writes nothing to the trust file or the pin, and only on a revision that is a 4.0 vault with this vault id, that passes load-time validation, and whose signature verifies: under the verified pair or `--pair` established below, or, with `--unattributed`, under the key the revision itself declares for its signer. It refuses under `MURK_STRICT` and in agent context, also on a terminal an agent can type into. These preconditions are the whole list: salvage does not inherit `murk diff`'s refusals, so a signer this machine never recorded, whose values the ordinary `murk diff --show-values` refuses to show, can still be salvaged with `--pair`.

**Verified pairs.** Each pair in the trust file has a `verified` flag. This is its single definition, and every command refers to it. The flag is set or cleared only at an interactive terminal (`/dev/tty`), outside agent context and outside `MURK_STRICT`, by a person's answer at that terminal, without `--yes`: a question that shows the full pair (`recipient SHA256:<full>`, `signer SHA256:<full>`) and asks the user to confirm that it matches what the person gave them out of band (in `circle authorize`, `group add --member`, `group confirm`, and `murk trust`), the same question for a pair given with `--pair <recipient fingerprint> <signer fingerprint>` or `--bundle FILE` (whose self-signature murk checks first), and `murk trust --unverify` to clear it. Nothing about this machine's own key is stored as verified. A pair is **own** when it equals the pair derived from the operator key loaded for this run (never a grant key) and that key's recipient is in neither the removals nor the pending removals of this machine's trust file; attribution treats an own pair as verified for that run only. Output names it **own**, apart from a verified pair: the word "own" in text, "CONFIRMED by this machine's own key, for this run" in salvage's banner, and the attribution value `"own"` in `--json`. No question is asked about the current own pair (in `murk trust` of a vault signed by the loaded key, say): there is nothing to store, and murk says that the pair is the machine's own. A removed or pending-removed key is never own, for any use of the word in this section, even on a stale revision it can still open. After a deliberate re-add (`circle authorize`, `murk trust --re-add`), the exact pair is own again on a run that loads that same key; this writes no flag, and it never makes a revision written while the key was removed load or count as current or as history: the load rules alone decide that. The stored flag records only a person's comparison. `murk trust --unverify` on the current own pair refuses: nothing is stored to clear. After a key change, the old own pair is no longer own: to salvage one's own old revisions, verify that old pair once at a terminal or give `--pair`. **A stored pair that contradicts the own pair.** When the trust file holds a verified pair for the loaded key's recipient with another signer fingerprint (a person compared a wrong pair), neither pair attributes that recipient's revisions on that run: salvage and `murk add --salvaged-from` refuse them as a contradiction that names both signer fingerprints ("this machine verified R with signer SHA256:…, but your key derives signer SHA256:…"), `--unattributed` shows them as UNKNOWN, and the header diff labels them contradicted. The stored pair is not own, so `murk trust --unverify R` clears its flag, after which the own pair attributes. Nothing else sets or clears it: with no terminal, in agent context, under `MURK_STRICT`, or under `--yes`, the question is not asked, the recording commands still work, and a pair they record stays unverified, which their output says ("recorded X's pair unverified: run without --yes at a terminal to verify it"). Where such a command records nothing for X (`--yes` without `--pair` never upgrades a pair held on another signer's word, [Independent confirmation](#signer-registry-in-a-40-vault)), it says, after its save, that the pair stays as held ("kept X's pair unverified: …"), or, when this machine holds no pair for X (the vouching rule dropped it, say), that X's pair is not confirmed on this machine. A `--pair` or `--bundle` that does not match the pair being recorded refuses the command in every case. A pair held on someone's word, or recorded by any other step, starts and stays unverified. The flag is separate from `added_by` and from independent confirmation: which pairs count, and which a save publishes, is unchanged ([Signer registry in a 4.0 vault](#signer-registry-in-a-40-vault)). A removed member's pair keeps the flag it had when they were removed.

**A wrong verified pair.** `murk trust --unverify <recipient fingerprint>` clears the flag of the exact pair recorded for that recipient, a removed member's included, by the terminal question of the definition above. It needs a readable trust file and the lock set, and refuses where that question cannot be asked (no terminal, agent context, `MURK_STRICT`), in the loss state, with a read-only pin directory, with no home directory and under `MURK_NO_SIGNER_PIN`. It takes no other flag. It changes nothing else: the pair stays recorded, counted and published exactly as before, and no trust decision changes.

**In `murk trust`.** The verification question is separate from acceptance. Where the definition above lets it be asked, `murk trust` asks it for the signer's full pair after the trust question, and also when the vault already loads (when `murk trust` otherwise records nothing), unless the signer's pair is the current own pair. A yes sets the flag on that exact pair if it is recorded, or on the pair this run records; it never records a pair by itself. A no leaves an existing flag as it was and a new pair unverified, and keeps the trust decision.

**Terminals.** Every question of the definition above, and salvage's commit-prefix question, reads its answer from the terminal (`/dev/tty`), never from stdin; salvage refuses with no terminal. A bundle may be given as `--bundle FILE` or `--bundle -` (stdin). `murk trust`'s trust question itself reads its answer as in 3.0.

**Attribution.** Salvage and `murk add --salvaged-from` attribute and veto a revision's signer only through verified pairs, never through the revision's own `bindings`, and never through the vouching rule or independent confirmation alone:

- An own pair (derived from the operator key loaded for this run, which this machine has not recorded as removed or pending removal) counts as a verified pair here.
- When this machine holds a verified pair for the signer's recipient, the revision's `bindings` entry must give exactly that pair and the signature must verify under it; a contradiction refuses: "REV is signed as X with signer SHA256:…, but this machine verified X with signer SHA256:…", unless `--unattributed` is given (below).
- A revision signed under a removed member's verified pair is attributed to them, and the banner says "Identity: the REMOVED member R, by the pair verified on this machine before the removal. This shows that R signed it, not that R may".
- An unverified pair that contradicts the revision (another signer for the recipient, or this signer for another recipient) only warns, naming the recipient and whose word or which unverified step recorded it: "this machine holds signer SHA256:… for R, unverified (on S's word)". Then `--pair` or `--unattributed` applies.

**Otherwise, `--pair`.** With no verified pair for the signer, salvage refuses unless the user gives the pair as evidence after an out-of-band check. murk accepts two forms: `--pair <recipient fingerprint> <signer fingerprint>`, the full pair typed by the user, or `--bundle FILE`, the person's key bundle, whose self-signature murk checks and whose pair it then shows for the same interactive comparison as for the verified flag ([Verified pairs](#salvaging-a-revision-from-before-a-revoke)); a bundle is evidence only after that comparison, and salvage's terminal requirement already refuses it without one. Either must match the revision's entry. The check may be with the person directly, or against a record the user trusts: the bundle received through a channel the user already trusts, or a fingerprint the person published elsewhere. murk shows the full pair (`recipient SHA256:<43 characters>` and `signer SHA256:<43 characters>`) to compare, and cannot judge the channel; a bundle's self-signature shows only that the holder of the signing key agrees to the pair. The banner says which form was used. The pair is used for this one run and never recorded. Because only verified pairs attribute, salvaging a teammate's branch needs `--pair` or `--bundle` on every machine that never verified that teammate's pair; `murk group confirm G` verifies the pairs of a group's members ahead of time.

**Rule 3 against verified pairs.** Before it accepts any pair, `--pair` and `--bundle` included, salvage checks the verified pairs: a signer fingerprint verified for another recipient, a removed member's included, is always refused, and `--pair` never overrides it (`--unattributed` reads it as UNKNOWN, below): "signer SHA256:… is verified on this machine for another recipient (R). One signing key never speaks for two recipients". A collision with an unverified pair, current or retained for a removed member, warns as above and never blocks a signer verified out of band.

**No pair at all.** `--unattributed` cannot be combined with `--pair` or `--bundle`. When no pair can be verified (the signer is gone and no independent record survives), salvage shows the values only with `--unattributed`. It still checks integrity: the signature must verify under the key the revision itself declares in its `bindings` for its signer, and an invalid signature is refused; a valid signature by an unknown signer is accepted. That proves the revision is intact as signed, not who signed it. A contradiction with a verified pair does not stop it: a person's comparison can be wrong, so a revision is never stranded by one. Such a revision is shown as UNKNOWN too, with the contradiction named, and nothing is recorded. The banner says "Identity: UNKNOWN — anyone with push access could have written this revision", and every value it shows is marked owed rotation, whatever its audience. `murk add --salvaged-from --unattributed` applies the same check, sets markers and never clears one.

**The header diff.** The header-level `murk diff` after a revoke (rule 10) decrypts nothing of REF, so it cannot apply any rule that needs REF's groups. It runs when REF, judged from its header alone, is a 4.0 vault with this vault id that passes the header-level checks of [Load-time validation](#load-time-validation-1) (the strict reading of [Encodings](#encodings), canonical base64 included; the recipient types; the header's live references: `bindings`, `scoped`, `agents` and `signer`; the header-only grant and member split; `bindings` lengths, and no verifying key in two entries; epochs; every age file's stanzas and every sealed value's epoch; `sig` present with view 3), and lists a key this machine recorded as removed or is signed by one. It skips every check made once the meta is open (meta references, the historical references, which are all in the meta, group stanza counts, group envelopes, the meta side of the grant split), and judges none of REF's groups, grants or meta. It checks REF's signature under the key REF's own `bindings` declares for its signer: an integrity check, not attribution. Its result is the first of these that applies: (1) a signature that does not verify refuses, whatever else holds; (2) REF's `bindings` pair contradicts a verified or own pair, or the signer's recipient has a stored verified pair that contradicts the own pair (Verified pairs): "signer contradicts the pair verified on this machine"; (3) the signer's pair is verified or own: labelled with it, "verified on this machine" or "own"; (4) REF's fork fingerprint is one the trust file holds; (5) unattributed. For (4) it says "content accepted earlier on this machine; signer not attributed": the signed message leaves out `sig`, so that fingerprint does not name a signer. For (5) it labels the view "unattributed: REF's signer is not verified on this machine", and names `murk salvage REF --pair …` or `murk salvage REF --unattributed` for the values. With `--json` the view carries `"trusted": false` and `"attribution"`: `"verified"`, `"own"`, `"contradicted"`, `"content-accepted-earlier"` or `"unattributed"`. Salvage's other preconditions do not apply to it.

**Removed members.** Wherever salvage names a removed member (the banner, "the REMOVED member", the owed-rotation marks), a removed member is any of these: a key this machine's trust file records as removed or pending removal; a key that the read-only load of the current vault computes as removed and does not commit (a trusted member that the current vault, newer than every vault this machine accepted, no longer lists, rule 10); and a recipient of REV that the current vault no longer lists. So `murk salvage ORIG_HEAD` straight after pulling a revoke counts the revoked member, though no load has recorded the removal yet, and marks every value of REV that they could read.

**Review.** Salvage then shows the banner and asks, on the terminal, for the first 12 characters of the resolved commit id. There is no `--yes`, and with no terminal it refuses, so it never exports unattended. With `--json` the banner and the question go to stderr. The banner, with every name and value escaped as below:

```
SALVAGE. murk salvage reads .murk at commit 3f2a9c… (REV), which this machine refuses to load,
because it lists alice (recipient SHA256:<full>), removed from this vault on this machine.
Signer: bob, recipient SHA256:<full>, signer SHA256:<full>.
  Identity: CONFIRMED by a pair verified on this machine | CONFIRMED by this machine's own key,
            for this run | CONFIRMED by --pair (typed) or --bundle FILE, for this run only
            | the REMOVED member, by their pair verified before the removal
            | UNKNOWN (--unattributed: integrity checked, identity not).
Content: UNTRUSTED. Anything in it may come from a removed member. Review each value before
  you add it again.
Time: UNPROVEN. murk cannot tell whether it was written before or after alice was removed:
  its counter and its signature say who wrote it, not when.
Type the first 12 characters of commit 3f2a9c… to show the values this key can read:
```

**Output.** Salvage decrypts only what this machine's own key opens: the revision's meta (with the `shared` key), the `shared` audience, the groups this key is a member of in that revision, and its own private values. It never decrypts with another key. It prints each value with its name and audience, and whether it differs from the current vault's value, one line each, escaped as `murk diff --show-values` escapes them (`.env` quoting, every control and invisible character escaped), so a value cannot fake the banner or a label. `--json` carries the exact bytes, under `"salvage": true`. It marks a value **owed rotation** when any of these holds, learning group membership from the revision's meta:

- the value's schema entry in the revision, or the current entry for that name, carries `revoked_at`;
- a removed member could read it in the revision: a `shared` value, or a value of a group the removed member was in, or of a group whose membership the revision's meta does not show this key (counted as readable).

The mark reads: "a removed member could read this value, or it already owes a rotation. Rotate it at its source; do not add it again as it is". For a marked value, the only command salvage offers is `murk add KEY --salvaged-from <commit id> --vault P --group A` (with the same `--pair` or `--bundle` when it used one, or `--unattributed` when it ran with that flag), where `A` is the value's audience in the revision (`everyone`, a group name, or `me`); it never prints a plain `murk add` for it. Every argument (the key name, the vault path, the group, the commit id, the fingerprints) is shell-quoted in POSIX single quotes, so a path with spaces or shell characters replays to the same target; `--json` gives the command as an argv array, `"replay": ["murk", "add", …]`. `murk add --salvaged-from` requires `--group` and refuses when it differs from the value's audience in the revision, so a group value is never republished as shared. When that group no longer exists in the current vault, it refuses: "group G no longer exists here. Create it (`murk group create G`) or choose the audience yourself with a plain `murk add`, which keeps no salvage check".

**Adding values again.** murk cannot tell from a value's bytes whether it was rotated at its source: a value that differs from the current one, or from what salvage showed, may still be an older one the removed member saw. So `revoked_at` is never cleared by comparing values. A plain `murk add KEY`, salvaged or not, keeps `revoked_at` on an entry that has it, and with `--salvaged-from REV` (salvage prints this form of the command for each marked value, with the resolved full commit id and an explicit `--vault P`, never the ref the user typed) it reads that one revision, attributed and confirmed exactly as salvage does, and sets `revoked_at` when the value equals one salvage marks for that name there. A value that matches no marked value of that name in the revision is refused, so a typo or an edited copy of an exposed value never loses its debt: "this value is not one murk salvage marked for KEY in <commit id>. For a value rotated at its source use `murk add KEY --rotated`; for another value use a plain `murk add`". For a revision whose signer salvage accepted only through `--pair`, the command is `murk add KEY --salvaged-from REV --pair <recipient fingerprint> <signer fingerprint>`, and salvage prints it with the same pair. That pair is used for this run only and is never recorded. Without a verified or matching pair, or `--unattributed`, `murk add --salvaged-from` refuses with salvage's attribution message and writes nothing; it never skips the check. `murk add --salvaged-from` has the same precondition that the current vault would load normally for this operator key, checked the same read-only way before its own save; only that save writes, as any save does. It shows no value of the revision, so it asks for no typed commit prefix: the full commit id on its command line is the confirmation. It needs the same attribution as salvage (a verified pair, a matching `--pair` or `--bundle`, or `--unattributed`, which only sets markers), and refuses under `MURK_STRICT` and in agent context, outside git, with a grant key and in the loss state, as salvage does. A plain `murk add` of a name the current vault does not hold, on a machine whose trust file records a removal from this vault, warns: "this machine recorded a removal from this vault. If this value comes from a revision from before it, add it with the command `murk salvage` prints, so it keeps its rotation debt". `--salvaged-from` takes only a full 40- or 64-character commit id, and refuses a ref name or a short id: "--salvaged-from needs the full commit id that murk salvage printed". Without `--salvaged-from`, `murk add` reads no other revision. `revoked_at` is cleared only by an explicit statement that the value was rotated at its source: `murk rotate KEY`, or `murk add KEY --rotated`. `--rotated` also works where `--delete-groups` deleted the value's slot and `murk rotate` refuses the missing slot; `murk rm KEY` removes the entry when the secret is retired. `murk doctor` reports every marked entry until then.

**What it never does.**

- It never writes: no vault file, no pin, no trust file, and no git object. The pin, the trust file and the vault bytes are unchanged afterwards.
- It never makes the revision count as current, as history this machine vouches for, or as a merge authority, it never records a pair, and it never makes the removed key's signature count anywhere else.
- It never treats the revision's `generation` or its signature as evidence that the revision predates the removal: an ML-DSA signature shows who signed, not when.

### Size

A 4.0 write whose file would be larger than 8 MiB (`VAULT_BLOB_LIMIT` in `src/git.rs`, the largest vault revision the history check reads) is refused before anything is written: "the vault would be N MiB, larger than the 8 MiB that murk reads from git history. Nothing was written". The size is of the bytes written, the final newline included. This covers every write of a 4.0 file by this release: a save, a keyed merge, a merge without a key, and a conflicted file that the 4.0 driver writes. A conflicted file over the limit is not written: the working file stays ours, and the driver says so. A keyless driver adds that the merge must be done again with a key, and a keyed one that the merged vault would be over the limit. The 64 MiB limit on every read (`MAX_VAULT_BYTES` in `src/validate.rs`) and on 3.0 writes (`vault::stage` in `src/vault.rs`) is unchanged. A 4.0 file over 8 MiB that another tool writes (a text merge without the driver, say) is a revision the history check cannot read ([Trust](#trust), rule 8, unknown history refuses).

When a save is refused for size, the ways out are removing secrets or groups. Removing grants does not help: `revoked_grants` grows by one entry per revoked grant and is never pruned ([Meta](#meta)), so a vault with heavy grant churn can approach the limit.

The write number adds 8 bytes to each sealed value and direct seal, and the owner tag 32 bytes to each member's private value ([Value encryption](#value-encryption)). Both change no value that a write keeps. The value record of rule 14 grows the trust file by about 70 bytes for each judged value and each branch with a mark.

Expected sizes, with every secret in the `shared` audience, a 64-byte value and about 190 bytes of schema and JSON per secret. Each member adds about 3.8 KB to the header (a 1.96 KB recipient and a 1.75 KB verifying key) and a 2.1 KB stanza to the `shared` wrap. An age file adds about 0.3 KB, and the signature 3.3 KB. "Without envelopes" means one age file per value with a stanza for each member.

| Members | Secrets | With envelopes | Without envelopes |
| ------- | ------- | -------------- | ----------------- |
| 5 | 50 | 52 KB | 0.6 MB |
| 5 | 500 | 212 KB | 5.4 MB |
| 20 | 50 | 142 KB | 2.2 MB |
| 20 | 500 | 302 KB | 21 MB (over 8 MiB) |
| 50 | 50 | 323 KB | 5.5 MB |
| 50 | 500 | 482 KB | 52 MB (over 8 MiB) |

Each group adds 0.3 KB plus 2.1 KB per member, from its creation. Each private value and each grant copy or record adds about 2.4 KB.

### Recovery

A post-quantum recovery phrase is the marker word `pq` followed by the 24 BIP39 words that encode the 32-byte seed. A phrase without the marker always restores a legacy key. `murk recover` prints the phrase of the key's own kind, `murk restore` restores either kind from its phrase, and neither ever converts one kind into the other.

Never put `pq` in front of an old legacy phrase. That makes a post-quantum key from the same 32 bytes as the legacy key, and anyone who recorded the legacy public key can recover those bytes with a quantum computer. murk cannot detect this. The docs, `murk init --pq` and `murk recover` say so.

### What must hold: tested refusals

Each item is a refusal, a failure or a load that a test must produce. A refusal test passes only when murk refuses with the stated error and writes nothing, and each has a positive control that reaches the refused step.

- **Audiences.** A member outside group `G` cannot unwrap `G`'s envelope or decrypt a `grouped` value of `G`. A member cannot decrypt another recipient's `scoped` value. A grant cannot unwrap the `shared` envelope, the meta or any group.
- **Writers outside the audience.** An operator who changes a shared value in a grant's scope refreshes the grant's copy, and the new copy decrypts with the grant's key. The operator's key, and every other member's, fails to decrypt that copy and the grant's record. A member outside `G` cannot write any `grouped` value of `G`. `agent grant` refuses a key with only a group value.
- **Bound ciphertexts.** A sealed value or direct seal copied to another secret name, to another audience or recipient, under another epoch (with the epoch bytes changed to match), into another vault with the same audience, and with its format byte changed fails to decrypt or fails its binding check, and the load reports tampering. So does a `wrap` moved to another audience's place.
- **Removal.** After `circle revoke R` and after `group rm --member R`, no wrap of an affected audience has a stanza that `R`'s identity opens, and a value written afterwards does not decrypt with `R`'s key. This holds for the result of each merge case, (a), (b) and (c), keyed and without a key, with the removal on ours and on theirs. A value from the branch that had not seen the removal is dropped or re-sealed without `R`, and gets `revoked_at`.
- **Self-removal and outside revokes.** `group rm G --member` naming the saving key is refused and names a remaining member. `circle revoke R` by a member who cannot open a group that holds `R` is refused; after `group rm G --member R` by a member of `G` it goes through; `--delete-groups G` deletes `G` and its values and marks them `revoked_at`. A revoke that orphans a group is refused without `--allow-orphan`. Another machine refuses a `--delete-groups` revoke under rule 7 and accepts it after `murk trust`.
- **Epochs.** A file in which a value's epoch is not its audience's current epoch fails the load. A merge result never holds one. A vault that reuses an epoch with another member set is refused on a machine that recorded that epoch. Two branches that each add a first value to a group that the ancestor already had merge cleanly with a key.
- **Add-only re-seal.** With `K=v0` in the ancestor, ours adding a member and setting `K=v1`, and theirs setting `K=v2` under the old epoch, the keyed merge is a conflict for `K`, with ours and theirs swapped too. A merging key that cannot open the ancestor's epoch gets a conflict, not a fresh key.
- **Registry.** A non-member of `G` who writes an entry pairing a member of `G` with their own key never gets a signature accepted as that member's, before and after the removal of the member who wrote the entry, and separately before and after the removal of whoever authorized the member, starting from a pin that recorded the member and from one that never did. `murk trust` records only the signer's own pair as confirmed. A vault signed by someone else that pairs a pinned recipient with another signer fingerprint loads, and the other pair is not recorded, when that signer fingerprint is not pinned for another recipient, removed or not (tested on its own); when it is, the vault is refused by rule 3 (tested on its own); a vault signed as that recipient under the other key is refused (rule 4). A vault that pairs one signer fingerprint with two recipients, or a signer fingerprint pinned for another recipient, is refused (rule 3). Dropping an entry drops the entries recorded on its recipient's word. A history load and a load under `MURK_TRUSTED_SIGNERS` record no entry and no epoch. A vault that removes the voucher of its own signer loads, and that signer's next save is refused until `murk trust`.
- **Merge laundering.** Starting from machines with no recorded pair for `X` (a member of `G`): a non-member of `G` adds an entry pairing `X` with their own key on a branch, and a member of `G` merges it with a key, ours and theirs swapped. The merged file carries no entry for `X` that the merging machine did not confirm independently, and a later vault signed as `X` with that key is refused everywhere. A merge by a machine with no trust records writes only its own entry.
- **Voucher outlived.** Starting from machines with no recorded pair for `X`: a merge by `P`, whose machine holds `X`'s pair on `A`'s word, never publishes that entry, so no machine attributes it to `P`, and after `A`'s removal `X`'s next signed save is refused until `murk trust`.
- **Group join.** `A`, not in `G`, authorizes `X`. A member `P` of `G` then adds `X` to `G`, by a save and by a merge. On a machine `N` that held `X`'s pair on `A`'s word, a vault signed as `X` is refused until `murk trust`, or until a later vault by `P` carries the entry. With the interactive check in `group add --member`, `P`'s next save makes `X`'s next save load on `N` without `murk trust`. With `--yes`, it does not. The group-add vault itself never re-pins the entry on `N`. On `A`'s own machine nothing changes.
- **Merge against the ancestor's groups.** `N` holds `X`'s pair on `A`'s word (`A` not in `prod`, `X` in no group). `main` gets `P`'s `group add prod --member X`, which `N` fast-forwards without loading. A branch from it, signed as `X` under a second signing key that `A` holds and that `N` holds as `X`'s pair on `A`'s word, adds `A` to `prod` with a key `A` made. `N`'s keyed merge refuses that side as unconfirmed, with ours and theirs swapped.
- **Voucher leaves.** `B` vouched for `X` while both were in `G`. A member removes `B` from `G` but not from the vault. On machines that held `X`'s pair on `B`'s word, `X`'s next signed save is refused. After `murk group confirm G` on one machine, which publishes the pairs in its own save, it loads on the other machines.
- **Group deleted by a non-member.** A vault signed by a trusted non-member of `G` that deletes `G` while revoking one of its members, while another member of `G` is a recipient, is refused on another machine with trust records and in a keyed merge (ours and theirs swapped), with and without an earlier vault file in git, and with the `revoked_at` markers present and missing. After `murk trust`, which shows the deleted group, the deleter and the marked entries, and the group's earlier values when git holds the revision at the mark, it loads, and `deleted_groups` holds `G`. `murk diff` names the deleter. A deletion by a member of `G` loads without `murk trust`, and so does an `--allow-orphan` revoke whose group had no other member who is a recipient. A vault that re-creates `G` under the same name afterwards follows *Deleted groups*.
- **Unpublished authorize.** An authorize whose vault rename fails leaves no pair in the trust file, and the genuine bundle can be authorized afterwards.
- **Confirmation paths.** The vault that drops an entry does not re-pin it, and a later vault by a confirmed group member does. `--pair` with the matching pair upgrades a held entry, and with another pair is refused. `--yes` in `group add --member` and `group confirm` does not upgrade a held entry. `circle authorize --yes` of a removed member whose pair this machine holds on another signer's word is refused (a current member is refused earlier, as already a member), and after the original adder `A` is removed, no other machine believes that pair on the authorizer's word. `group confirm` with no key in the vault, no `--bundle` and no git revision signed by the member refuses, and with `--bundle` succeeds. `group confirm` publishes the confirmed pairs in its own save.
- **The member's own pair.** A member whose vault carries a wrong pair for them, loading on a fresh clone after `murk trust`, records only their own pair, and their corrected save loads on their own machine at once. An unpinned peer follows the vouching rule, a peer that pinned the wrong pair refuses, and the new-key way out works.
- **Own removals.** After a consent-only `murk trust --re-add C` (the vault does not list `C`, so `C` is neither trusted nor removed here), this machine's own `circle revoke C` records the removal, and a stale fork signed by a trusted signer that still lists `C`, numbered above the mark, is refused on every branch. The same holds when the save stops after writing the pending removal, after the vault rename, after the committed trust-file write and after the marker write, and when the next command runs in another worktree of the repository, on the same branch or another. It holds when, after a stop following the rename, the old vault bytes are back at the path before the next read: by `git restore`, and after the user commits the new vault and checks out a revision whose vault equals the old bytes. A pending removal from a save that stopped before its rename counts too, and `murk trust --re-add C` clears it. A restored old vault that lists a pending-removed key is refused on a read under `MURK_NO_SIGNER_PIN` and on a read with a read-only home directory, which leave the trust file unchanged; the next write with the lock records the removal as committed. A pending removal of a key already recorded as removed leaves the record as it was.
- **Removals on every branch.** With `C` recorded as removed from main, a branch `b` made before the removal that still lists `C` is refused on load and on save, on `b`, on a detached HEAD and outside git, also when this machine accepted `b` before and when `b`'s history never held the removal; a vault signed by `C` is refused everywhere. A keyed merge of main into `b` (and of `b` into main), where `b` changed values but not the member list, is clean: the result does not list `C`, its audiences have fresh keys, `b`'s values are re-sealed with `revoked_at`, and the merged `b` loads. Where `b` also changed the member list, the merge is a conflict. After `murk trust --re-add C`, or this machine's own `circle authorize` of `C`, `b` loads.
- **Salvage.** For each case, in both merge directions, the values end up recovered on a current branch through `murk salvage` and `murk add`: a branch signed by the removed key `R`; a common ancestor signed by `R`; a diverged branch whose emergency group deletion cannot be redone; a branch from before the revoke that also changed the member list (a conflicted merge). Each merge outcome is the one [Merges in a 4.0 vault](#merges-in-a-40-vault) states: clean when the stale branch did not change the member list, a named conflict otherwise, and a side signed by `R` refused. The removed member's own private value and a revoked grant's record changed on the stale side are named conflicts, never dropped silently. `murk salvage` leaves the pin, the trust file, the vault bytes and git unchanged, and after it a merge still refuses the side signed by `R`, and the revision is never an authority.
- **Verified pairs.** At an interactive terminal, outside agent context and `MURK_STRICT`, without `--yes`, the comparison question sets the flag for a pair recorded by `circle authorize`, `group add --member`, `group confirm` and `murk trust`, also for a pair given with `--pair` or `--bundle`; salvage then attributes through it without `--pair`. Headless `--pair --yes` records the pair unverified and says so. `--bundle --yes` without `--pair` in `group add --member` and `group confirm` records nothing (`--yes` never upgrades a pair held on another signer's word, and the vouching rule may then drop it), and the output says the pair is not confirmed on this machine, or kept unverified where it is still held. A `--pair` that mismatches the pair being recorded, or the `--bundle` given with it, refuses. Under `MURK_STRICT` on a terminal, and in agent context, the question is not asked and the pair stays unverified. `murk trust --unverify` clears the flag at such a terminal, and refuses with no terminal, in agent context, under `MURK_STRICT`, in the loss state, read-only, under `MURK_NO_SIGNER_PIN` and with another flag; it clears a removed member's pair. `murk trust` of a vault that already loads asks the verification question; a yes sets only that pair's flag and records nothing else, a no leaves an existing flag set. Piped stdin never answers a verification question. Salvage with `--bundle` shows the pair and refuses when the comparison is declined. Setting the flag changes no load or save result: with and without it, every published vault, every keyed merge result and the vault `group confirm` writes are the same, compared by semantic state (recipients, bindings, schema, envelopes' members, plaintext values, meta) with only `verified` toggled; with a fixed clock and fixed test randomness, by signed view too. No published data holds `verified`. `murk trust --unverify` clears it after showing the pair and changes nothing else; salvage then needs `--pair` again. A revision that contradicts a verified pair salvages with `--unattributed` as UNKNOWN, every value marked, and nothing recorded. Where the question is asked, answering no in `murk trust` keeps the trust decision and leaves the flag unchanged. An agent run with a grant key never marks any pair verified. Under `--yes` with a matching `--pair`, `circle authorize` of a recipient held on another member's word goes through and records the pair as independently confirmed but unverified; without `--pair` it is refused (step 7). `circle authorize --bundle --yes` without `--pair`, for a recipient held on another member's word, is refused (step 7). A headless `murk init --pq` and a headless first record of this machine's own pair store the pair with `verified` `false` (the field is always present), and leave a stored `true` as it was; salvage of this machine's own revisions attributes through the loaded key; after a key change the old own pair needs a terminal verification or `--pair`; `murk trust --unverify` of the current own pair refuses. A key this machine recorded as removed, or as pending removal, is never own: salvage and the header diff do not attribute through it, and `--unverify` of it is not refused as own. Salvage and `murk add --salvaged-from` refuse when the vault at the current path is a stale revision that rule 10 refuses, even when the loaded key opens its meta. A key re-added on purpose is own again only on runs after the re-add that load it, and a revision it signed while removed still does not load. A salvage run leaves the trust file and the pin byte for byte unchanged even where a normal load of the current vault would have recorded something (a new epoch, a removal, a mark).
- **Salvage attribution and review.** A revision whose `bindings` pair contradicts a verified pair (a removed member's included) is refused. A signer whose pair here is unverified (held on someone's word, recorded by `--yes`, or independently confirmed without the check), even one the vouching rule counts, is refused without evidence; a matching `--pair` or `--bundle` is accepted and recorded nowhere, another pair is refused, and a bundle whose self-signature fails is refused. An unverified pair that contradicts the revision warns. When a removed member's vouched pair claims `X`'s real signer fingerprint, `X`'s genuine revision salvages with a matching `--pair`, showing the warning. A signer fingerprint verified for another recipient is refused with `--pair`, and shown as UNKNOWN with `--unattributed`, every value marked and nothing recorded; so is a revision that contradicts its own recipient's verified pair. A revision whose own `bindings` pair one signer fingerprint with two recipients is refused at load-time validation, with `--unattributed` too. `--unattributed` together with `--pair` or `--bundle` is refused. With no pair, `--unattributed` accepts a revision whose signature verifies under its own declared key, refuses one whose signature does not, shows the UNKNOWN identity line and marks every value; `murk add --salvaged-from --unattributed` checks the same, sets markers and refuses to clear one. `murk diff` after a revoke attributes the header view only through a verified pair; with a fork fingerprint the trust file holds it says "content accepted earlier on this machine; signer not attributed", also for identical content re-signed by another listed key; otherwise it labels the view "unattributed". After `murk group confirm G`, a group member's branch salvages without `--pair`. The banner states identity (with the evidence form), content and time separately. Salvage refuses outside git, with a grant key (before any slot is opened), in the loss state, under `MURK_STRICT`, in agent context, with no terminal (an unattended export, `--json` included), and with a wrong commit prefix typed. A value holding newlines and terminal escape sequences prints on one escaped line and cannot fake the banner or the owed-rotation label. The replay command for a vault path holding spaces, quotes and `$`, run in a shell, and the `--json` argv, both reach the same vault, key and group; the command printed after `--pair`, `--bundle` or `--unattributed` carries it, in both forms, and each, run as emitted, is accepted and sets the marker. It carries the resolved full commit id and `--vault P`, also when `REV` was a branch name; `murk add --salvaged-from` refuses a branch name and a short commit id. The printed command for a group value carries `--group G`; `murk add --salvaged-from` without `--group`, with another audience, or for a group the current vault no longer has, is refused and writes nothing. Salvage prints only the `--salvaged-from` command for a marked value. A plain `murk add` of a name the current vault lacks warns after a recorded removal. `murk add --salvaged-from` asks for no prefix, and refuses under `MURK_STRICT`, in agent context, outside git, with a grant key and in the loss state.
- **Owed rotations after salvage.** Salvage marks a value whose source or current entry has `revoked_at`, a `shared` value, a value of a group the removed member was in, and one of a group whose membership it cannot see. Adding a marked value again with `murk add --salvaged-from REV` sets `revoked_at`, and `murk doctor` reports it; a plain `murk add` reads no other revision and keeps an existing `revoked_at`; so does a plain `murk add` of a different value. Only `murk rotate KEY` or `murk add KEY --rotated` clears it. `murk add --salvaged-from REV` for a revision whose signer this machine never recorded refuses without `--pair`, refuses with a pair that does not match, and with the matching `--pair` sets `revoked_at` and records no pair; salvage prints the replay command with the pair it used. After `--delete-groups` deleted a slot, `murk rotate` refuses and `murk add KEY --rotated` clears it, and `murk doctor` stops reporting it. `murk add --salvaged-from` of a value that matches no marked value of that name in the revision is refused and names `--rotated` and a plain add.
- **Diff after a revoke.** After a fast-forward pull of a revoke, `murk diff ORIG_HEAD` shows recipients with the removed key named, the schema and the changed value slots, labelled "ORIG_HEAD lists a removed member", and opens nothing of `ORIG_HEAD`, neither its meta nor any value. Its `--json` carries `"trusted": false` and the attribution; a REF whose `bindings` contradicts a verified pair is labelled as contradicted; an unattributed REF whose signature fails under its own declared key is refused. The header diff runs on a REF whose meta would fail its meta-side checks, skipping them; a REF with a failed signature is refused under every label; a contradiction is reported before a fork-fingerprint match.
- **Untouched group.** A merge of a branch from before a revoke, by a key that is not a member of a group the revoke rotated and the stale side did not touch, is clean: that group's epoch comes from the revoke side.
- **A group's key from outside.** A vault member outside a group who gives it a fresh key and epoch, with its members unchanged and its values dropped, is refused by a load, by a save on that vault and by a keyed merge side; a member's fresh key with the members unchanged loads.
- **Another key under a known epoch.** A vault member outside a group who gives it a key he made under the epoch id it has, or under an epoch id it had before, is refused by a load, a save on that vault, a next-state load and a keyed merge with that revision as a side or as the ancestor; a member of the audience doing the same loads, and the trust file then binds the epoch to the new key. A revision that moves a group back to an older epoch it had, made by someone outside the group, is refused as a new key.
- **Next-state removal.** A removal recorded by a next-state load of a previously accepted branch refuses a vault listing the key on main too.
- **Trust file in every mode.** With a valid trust file and no pin, a load under `MURK_TRUSTED_SIGNERS` applies its removals, kinds, epochs and deleted groups (a non-member's group deletion is refused), and a `murk diff` with the marker present and the trust file missing is refused with the loss message.
- **Retirement ignored.** An older murk runs `--shares-identity-with` on a 3.x file that shares a 4.0 vault's id, recording the 4.0 path as retired and deleting its marker; after the 3.x copy is deleted, the 4.0 vault loads from its intact trust file.
- **Keyless kinds.** A keyless merge whose inputs mix a 4.0 file and a 3.x file exits 1 with conflict markers naming both kinds.
- **Wrong pair.** `circle authorize` shows the full pair and asks. A member whose recipient the vault pairs with another key gets the warning, and their next save writes their own entry in its place. After a new key is authorized and the old recipient revoked, the new key's saves load and the old pair stays refused. `--re-add` never replaces a pinned pair.
- **Liveness.** A machine dormant while a member was authorized and then removed, and a fresh clone after `murk trust`, load a later vault signed by a pinned signer. A member authorized on two branches merges cleanly. A removed member authorized again with the same bundle loads after `murk trust --re-add` on a machine that recorded the removal, and on the authorizing machine without it. Liveness covers missing provenance only: a vault that breaks rule 3, the rollback rule or the format rules is still refused.
- **Bundles.** A bundle whose signature fails, one whose signer fingerprint is paired with another recipient, one for a current grant key and one for a revoked grant key are refused at `circle authorize`. `circle authorize` refuses an X25519 key, an `ssh-ed25519` key, an `ssh-rsa` key, `github:USER`, a plugin recipient and a bare `age1pq1…` key in a 4.0 vault. A 4.0 file that lists any of them but a bare `age1pq1…` key fails the load. A file that lists an `age1pq1…` key with no `bindings` entry loads: that is a member whose entry this revision does not carry ([Load-time validation](#load-time-validation-1)).
- **Signatures.** An unsigned or stripped 4.0 vault is refused for every key, and `murk trust` refuses to re-sign it. A vault signature checked with the bundle context, and a bundle signature checked with the vault context, fail. Two signatures of the same content give the same fork fingerprint.
- **Post-quantum only.** A wrap or direct seal with a stanza other than `mlkem768x25519` (the p256 post-quantum tags included), or with a stanza count other than its audience size, fails the load, and the same check stops a save before it publishes.
- **Kinds and versions.** A 3.x file at a vault id this machine knows as 4.0 is refused, and `murk trust` refuses it. A 4.0 file at an id this machine knows as 3.x is refused, and `murk trust` refuses it too, with the message naming `murk init --pq`. A 3.x pin with no key (written under `MURK_TRUSTED_SIGNERS`) gets no refusal from the upgrade: under `MURK_TRUSTED_SIGNERS` its 3.x vault loads as before, and a keyed load without the variable needs `murk trust` exactly as in 0.15.5, because the pin names no trusted signer. After a murk 0.15.3 rewrites the pin in a shared home directory, the 4.0 records and the marker still apply. A 4.0 fixture parses with the 3.x serde types (so murk 0.14 and later reach their version check), and this build refuses a major 5 file with "written by a newer murk". Two vault files with one vault id are refused outright, on both paths and by `murk trust` and `--shares-identity-with`, for each combination: 4.0 and 4.0, 4.0 and 3.x, 3.x and 3.x where either path's trust file or marker says 4.0. Two 3.x files whose records are 3.x keep the 3.0 rule.
- **Counter limit.** On a machine whose trust file holds an overall mark of 2^53 − 1, every save and keyed merge is refused, `murk trust` of an earlier revision lowers only the branch mark and keeps every removal, pending removal and `--re-add` decision, and a new vault made with `murk init --pq` works. `murk trust` warns before accepting a 4.0 vault at 2^53 − 1.
- **Keyless merges.** A 4.0 merge without a key whose result differs from ours in `bindings`, `envelopes` or `agents` exits 1, and so does one where theirs changed covered content that the result does not carry.
- **Size.** A save, a keyed merge, a merge without a key and a conflicted merge whose 4.0 file is larger than 8 MiB are refused, and the vault file is unchanged.
- **References.** `agent revoke`, `agent grant --renew` and the reload after each succeed, and the revoked grant's tombstone still refuses a vault that lists it as a live grant. `murk trust --re-add` of a revoked grant writes nothing, and the next save drops only the re-admitted ids.
- **Trust file.** Each case below runs against a 4.0 vault. Against a 3.x vault at an id with a witness, or at a path with a 4.0 marker, each loss case is refused as a downgrade instead, and `murk trust` refuses it (rule 6, Order of checks):
    - the trust file missing, corrupt, naming another vault id, and holding duplicate entries in a list: every load, save and merge is refused with the loss message, and after `murk trust` (full pairs shown) the vault loads as on a fresh machine;
    - the trust file present with the pin missing, and with the witness missing: the vault loads with every fact kept, a pending removal included, and the next write restores the marker and the witness;
    - the witness present and the trust file deleted: every place refuses with the loss message, a fresh clone and a new git layout included, never a fresh start;
    - the witness missing and the trust file unreadable: refused for a 4.0 vault with the loss message;
    - the witness, the trust file and the marker all missing: the machine is fresh;
    - the product of every stop point of rule 12 with each of those file states, with the old vault bytes restored at the path, and with the next command in a sibling worktree on the same and another branch: a removal recorded before the fault stands, and one lost with the file shows the loss message, never a silent load;
    - a crash during each atomic replace (before the rename and after it, before the directory fsync): the old or the new file, never a mix;
    - a corrupt trust file, a corrupt witness, and each naming another id, with no marker in the pin: refused for a 4.0 vault; a 3.x vault with that id loads with a warning naming the file, and its `murk trust` and keyed merge leave the file in place; a valid witness for its id refuses it as a downgrade; files for other vault ids never change a 3.x result;
    - a valid trust file with a pin naming another vault id, and with a corrupt pin: the 4.0 vault loads from the trust file; deleting the corrupt pin keeps every fact;
    - the loss state against each kind of load: keyed operator loads, `MURK_TRUSTED_SIGNERS` loads, saves, keyed merges and every `murk trust` but the recovery of rule 7 are refused; a grant load and `verify --signature-only` are not; a `MURK_TRUSTED_SIGNERS` load on a machine with no files writes nothing;
    - recovery: the unreadable file's old bytes are at `pq-<vault id>.json.bad-<unix time>` before the new file exists, a crash between the two leaves the vault refused, and an earlier `--re-add` is not brought back;
    - every 4.0 write (save, keyed merge, grant write, revoke) with no home directory, with a read-only pin directory, and under `MURK_NO_SIGNER_PIN`, with and without a pin, and with a valid trust file and no marker: refused before anything is written, with the cause and the fix; a 4.0 load under `MURK_NO_SIGNER_PIN` still works;
    - `murk trust --shares-identity-with` on a 4.0 vault: refused with the message of rule 7, nothing changed;
    - after every refusal, the pin and the trust file are byte for byte unchanged; a read never completes a pending removal, it applies it.
- **One trust file for each vault id.** Each case uses two clones A and B of one vault in separate directories, and worktrees of each:
    - after the first trust, `git init --separate-git-dir`, `git worktree add --relative-paths` (a linked worktree that cannot name the main checkout), `git submodule absorbgitdirs` and `git mv`: a load, a save, a keyed merge and a revoke at the new place give the first-use notice, read and write the same `pq-<vault id>.json`, and create no other trust file; a stale fork listing a key removed before the change is refused there;
    - a stale linked worktree in each of those layouts never writes a trust file with fewer facts than the one it read: every removal, trusted signer and mark recorded before stays;
    - a revoke in A, then a load and a save in B of a revision that lists the key: refused with rule 10's message; the same with A stopped at each stop point of rule 12 (the pending removal applies in B); and with A and B swapped;
    - a revoke in A, then `murk trust --re-add` in B: the key loads again in A and B; a revision written while the key was removed and signed by it is still refused;
    - concurrent writers in A and B (saves, a revoke and a keyed merge, at each pause point of the lock): both hold the vault id lock, the writes run one after the other, and the final file holds every removal and mark of both; a writer whose candidates move restarts at most 16 times;
    - marks: B on a branch that A marked, below the mark: refused as rolled back; at the mark with another vault: refused as a fork; B on a branch with no mark and on a detached HEAD, listing no removed key: loads; listing one: refused;
    - T1, a separate vault with A's id and no shared history, ahead of every mark, at B: it loads read-only with the notice, records nothing, and a save there needs the place decision; answering "different" writes nothing; in agent context, under `MURK_STRICT` and with `--yes` the save is refused and the trust file is byte for byte unchanged;
    - T2, the same with a signer the records do not trust: `murk trust` at B asks the place decision before its review; "different" records nothing;
    - a keyed merge at the place of T1 needs the place decision as a save does: without a terminal it is refused and leaves git's ours file and the trust file as they were; "different" refuses; "same" lists the place;
    - T3, A saves (never pushed) and is deleted, then a fresh clone B is behind the mark, and in a second run at the mark with another vault: B is refused as rolled back and as a fork; the place decision shows A as missing; "same" lists B, and the ordinary `murk trust` review at B accepts the vault, lowers the branch's shared mark and names A; in agent context the refusal writes nothing;
    - the separate-vault way forward: after "different", `murk init --pq --from-copy` at B reviews B as a new vault and writes it under a new id with every value it opens; the values read back the same under the new id, a new trust file and witness exist for it, and A's trust file is byte for byte unchanged; it refuses when the key cannot open an audience, naming it, and in agent context, under `MURK_STRICT` and with `--yes`; its review says other members' private values and grant copies are not carried; a merge of another branch of the copy (old id) with B writes nothing; a stop at `witness`, inside the trust file's replace, at `before-rename`, `rename` and `pin` leaves B unchanged or the new vault complete, and A's file unchanged;
    - `--from-copy` and the old records: a stale copy listing a key this machine removed (and one with the removal pending) is refused, and with `--re-add K` the review shows K and the new vault lists it; a copy signed by a removed key is refused the same way; a copy holding a live agent grant gets a new vault without it, the review lists it, and A's file is byte for byte unchanged; a copy listing as a plain recipient a key it tombstones, or one the old records hold as a grant or tombstone, is refused with no override; a 3.x copy is refused; a copy whose file changed between the review and the rename is refused and P keeps the new bytes; `--from-copy` in the old id's loss state is refused; the published `bindings` hold only the operator's entry and the pairs confirmed in the review;
    - a clone that passes the lineage check (a fresh clone of a pushed history, and each layout and `git mv`, with the vault file unchanged) loads and saves at once with the notice and no question;
    - a place listed and then diverged (B's branch rewritten with another vault of the same members): it is judged as the same vault, as the limit of rule 7 states; its removals and marks hold at A, and `murk trust` there names A;
    - marks by name: a branch `main` in B with other content than A's `main` records the members A's `main` listed at its mark as removed when its next state loads, and those removals hold at A; `murk trust` on it lowers `main`'s mark for A too, naming A; outside git, a copy at B is judged against the highest mark over every place, and `murk trust` there lowers it for every place;
    - loss at a place without a marker: with the witness and the trust file deleted, a marked place refuses and a place without a marker is fresh; its first trust starts new records for every place;
    - `murk trust`, `--re-add` and `circle authorize` name the other places in their review and output, and rule 10's refusal names them;
    - ids: a 3.x vault whose id is not 32 lowercase hex never reads or writes a `pq-` file; an uppercase id is not mapped to a lowercase one; a dev-build `<hash>.pq.json` is ignored;
    - first use: at a place that passes the lineage check, the notice is the same in an interactive run, in agent context, under `MURK_STRICT` and with `--yes`; the first write or recording load adds the place to `places` once; a `MURK_TRUSTED_SIGNERS` load gives the notice and records nothing; `places` keeps the 64 entries with the highest `seq` and `accepted_heads` the 1024, and a dropped place is new again; a plain load does not rewrite the file; a lineage walk past 1,000 revisions or 64 MiB, and a shallow clone whose accepted revision lies past the boundary, fail the check, a 3.x or conflicted revision in the walk is skipped, and a second load at the same HEAD and file does not walk again; after a failure at a shallow boundary, `git fetch --unshallow` makes the next load pass and list the place, and nothing was cached; a cached failure stops applying after a new accepted head and after a recovery; a planted cache entry only makes the check fail, and a garbage cache is ignored and rewritten; no cache is written under `MURK_NO_SIGNER_PIN`, and a cache write that fails is not a refusal; the group rule, a revoked-grant tombstone and a signer pinned to another recipient at an unlisted place ask the place decision; a place decision whose records changed before the lock set refuses and writes nothing;
    - the witness: a crash at each stop point of a first trust and of `murk init --pq` (`witness`, the witness's own replace points, and the trust file's replace) leaves the machine fresh, or refused with the loss message at every place, never a load from empty records; `murk trust` then makes the first trust decision;
    - a 3.x writer takes no vault id lock, and writers of two vault ids never wait on each other's id lock.
- **Values (V1 to V7).** In each case, `alice` and `carol` are members of `prod`, and `bob` is a member of the vault outside it. Each refusal writes nothing, and each is reached after a control in which the same machine loads the vault before the change:
    - V1: each value a save writes carries the save's generation as its write number; a sealed blob whose write number was edited fails as tampering, and one sealed by a member with a write number above the vault's generation is refused, naming the number;
    - V2: a direct seal that `bob` writes into `alice`'s `scoped` slot with her public key, signed by `bob`, fails `alice`'s load and is not accepted by `murk trust`; `carol` still loads; `alice`'s `murk add K --group me` replaces it; a private value that `alice` wrote, carried byte for byte by `bob`'s save and by `bob`'s keyed merge, loads on `alice`'s machine;
    - V3: after `alice` changes a `prod` value and `carol` loads it, the earlier blob put back is refused on `carol`'s machine on `main`, signed by `bob` and signed by `alice`; so is a `prod` value that `alice` removed, put back; and `alice`'s earlier private value put back over her later one, and over its removal by `bob`, is refused on `alice`'s machine;
    - V4: a `prod` value that `bob` deletes, and an earlier `prod` value that `bob` puts back at a detached HEAD, are refused on `carol`'s machine; a deletion by `alice` loads;
    - V5: a keyed merge by `carol` whose theirs puts back an earlier `prod` value is a conflict, and `.murk` stays ours;
    - V6: `murk trust` on the refused vault of V3 names the key and both write numbers, shows no value, and the vault then loads;
    - V7: after `alice` takes `dave` out of `prod` and puts him back, which `carol`'s machine accepts at `main`'s mark each time, a keyed merge by `carol` whose theirs is the revision without `dave`, over an ancestor with him, is a conflict; two branches that each change `prod` on machines with different counters merge cleanly with `carol`'s key;
    - the 3.x value rows, each in its 4.0 form: a non-member's put-back on a marked branch and at a detached HEAD (R-GA-A3), another signer's change to a private value (R-GA-A8), saves carrying private values byte for byte (R-GA-A9), a two-parent commit with `git merge -s ours` that reaches a member's stale save (R-GA-A14, R-GA-A18), a deletion of a private value and its put-back (R-GA-A19), a member-signed file committed again under another parent (R-GA-recommit), a commit dated before its parent (R-GA-dates), and the merge bound (R-GA-bound).
- **Strict reading.** Each byte vector of [Encodings](#encodings) is refused with its field named, by a load, a merge side and a grant load. A `4.1` file fails with "written by a newer murk". A conflicted file whose ours was pretty-printed differently by hand, with nothing of theirs merged, still loads as ours.

### Test hook for interrupted saves

Rule 12 needs saves stopped at each publish point, which no outside process can do reliably. Builds with the Cargo feature `test-hooks` read `MURK_TEST_STOP_AFTER=<point>` and exit with status 86 right after that step, without cleanup. The temporary file of an atomic replace of the trust file is a file in the pin directory with a random name that starts with `.tmp`; the staged vault of a save is a file of the same kind next to the vault. A stop or a crash before the rename leaves that file behind. murk never reads it and does not delete it (another vault's write may be using the same directory at that moment), and the user may delete it. The points, in the order a save that removes a key reaches them:

- `pending-removal`: after step 1 of rule 12, the trust file with the pending record (a save that removes no key skips it);
- `before-rename`: the new vault is staged and not yet renamed;
- `rename`: after step 2;
- `pq-json`: after step 3, the trust file with the removal committed;
- `pin`: after step 4, the marker. A save that removes no key reaches only `before-rename`, `rename`, `pq-json` and `pin`.
- Inside an atomic replace of the trust file: `<point>.tmp-written` (the temporary file written and fsynced, before its rename) and `<point>.renamed` (after the rename, before the directory fsync), where `<point>` is `pending-removal` or `pq-json` (the replace that completes at that point), `trust` for the replace of `murk trust` or a recovery, `load` for a current load's, `merge` for a keyed merge's, `unverify`, `re-add`, `grant-revoke`, or `witness` for the witness's own replace.
- `witness`: in a first trust and `murk init --pq`, after the witness is durable (rule 7), before the trust file is written.
- `recovery-kept`: in the recovery of rule 7, after the unreadable file's bytes are kept at `.bad-…` and the directory fsynced, before the new trust file is written.

The feature is off by default and can never reach a shipped binary. `src/lib.rs` has `#[cfg(all(feature = "test-hooks", not(debug_assertions)))] compile_error!(…)`, so an optimized build with the feature (a third-party `--all-features` release build included) does not compile. The release workflow builds without it, and a test runs the string check (no `MURK_TEST_STOP_AFTER` in the file) on every binary the release workflow ships. A behaviour test runs a save with a valid `MURK_TEST_STOP_AFTER` on a build without the feature, which completes the save, and on a `test-hooks` build, which exits 86. An unknown point is an error in a `test-hooks` build.

### Properties the implementation's invariant harness must check

The model: revisions on several branches; machines with trust records, dormant, fresh (none) and CI (`MURK_TRUSTED_SIGNERS` only), and a murk 0.15.x component sharing a home directory; actors: members, group members and non-members, grants, a malicious trusted member and a repo writer with no key; operations: init, authorize, revoke, group create, add, remove (self-removal included) and delete, value add, edit and remove, grant mint, renew, re-scope and revoke, keyed and keyless merges with ours and theirs swapped, `murk trust`, `--re-add`, `group confirm`, `--pair`, `--bundle`, history loads, `murk salvage`, `verify --signature-only`, and a stop of any save at each point of its publish step. Each property holds for the writes of this release (compliant writers) and names its witness and a mutation of the implementation that makes it fail. A refusal, a conflicted file and a signed result are distinct outcomes.

1. **Audience.** In every reachable state each current ciphertext opens for exactly its audience: the membership of its audience in that revision. No grant opens a wrap or the meta. No compliant write gives a non-member of `G` a key of `G`, except a key the member held before leaving (property 2).
2. **Removal.** (a) No save made from a state that has seen R's removal from an audience produces a ciphertext that R can open, by R's identity, by any key R made or held, or by key material R retained from before the removal. (b) No merged current vault holds a ciphertext under an epoch whose audience included R after R's removal. A branch that has not seen the removal may publish ciphertexts R opens until it is merged. A deliberate re-admission (`circle authorize` or `--re-add`) ends the interval. On a machine that recorded R's removal, no vault listing R loads or is saved on any branch until it merges the removal or R is re-added on purpose. `murk salvage` writes nothing, decrypts only with this machine's operator key, attributes and vetoes the signer only through pairs a person verified on this machine or one-run `--pair`/`--bundle` evidence (or shows it as UNKNOWN with `--unattributed`, integrity checked and every value marked), never runs unattended, and never makes a revision that lists or was signed by a removed key count as current, as history or as a merge authority. A value it marks owes rotation until `murk rotate` or `murk add --rotated` states that it was rotated at its source; no value comparison clears it.
3. **Addition.** An identity added at epoch E opens nothing of an earlier epoch of that audience.
4. **Pairs.** A pinned pair is never replaced while it counts, and the pair of a removed member stays recorded. A dropped entry of a current member is recorded again only through `murk trust`, an out-of-band check on this machine, or a believed entry in a later vault, never by the vault that dropped it. A recipient never counts with two signer fingerprints, and a signer fingerprint never with two recipients.
5. **Vouching.** A signature counts only through an entry that counts by the 3.0 vouching rule ([Registry entries](#registry-entries)): no `added_by` (this machine's own key, the signer's own pair confirmed by `murk trust`, a pair the user checked out of band here, or a new pair this machine's `circle authorize` chose from a bundle for a recipient it held no entry for), or an adder who is trusted, not removed, has an entry that counts, and is a member of every group that holds the recipient, as pinned, in the vault and in the deleted groups. This holds whenever a key is read: after the recipient joins a group, after the adder leaves one, after a group is deleted, and for each side of a keyed merge under the authority ancestor's groups. Drops are transitive, and entries that vouch only for each other never count. A signed write (save or keyed merge) publishes only entries its machine confirmed independently, plus its own, and from a fresh trust file only its own. `--yes` never upgrades an entry held on another signer's word, no save publishes such an entry in any command (`circle authorize --yes` included), and a load never records a pair for the loading key's own recipient other than its own. Nothing in the file alone makes an entry believed.
6. **Liveness.** When only provenance is missing, a vault signed by a trusted signer whose pair is pinned loads on every machine, whatever other entries the vault holds. Structural refusals (rule 3, rollback, the format rules) still refuse. Revoke then re-authorize with the same bundle loads after the stated steps. A member authorized on two branches merges and loads.
7. **Merge.** Every value in every result is under its audience's merged epoch. Every dropped value is a named conflict. An add-only re-seal happens only after a three-way comparison shows a one-sided change. A keyless merge exits 0 only with ours' signed view and signature, and only when theirs changed nothing the result does not carry. Values a removed member could read are marked `revoked_at`. Merging a branch made before a revoke with the branch that holds it is clean when the stale branch did not change the member list, and a conflict otherwise. A one-sided removal takes the revoke side's epoch; a fresh key is made only when both sides rotated. A stale side's value from an epoch that held a removed member is re-sealed with `revoked_at` or is a named conflict, never dropped silently.
8. **Signatures.** Unsigned, stripped, wrong-view, wrong-context and cross-purpose signatures are refused everywhere. `murk trust` never re-signs a 4.0 vault.
9. **Trust records.** History loads and loads under `MURK_TRUSTED_SIGNERS` write no entry and no epoch. For a 4.0 vault every trust fact is in one trust file, written by atomic replace, so every crash leaves the old or the new file. A removal made by this machine's own save is recorded whether or not the key was trusted, and survives a stop at every point of the save, in this worktree and in any other worktree that runs next: from the first load after the vault rename, a stale fork listing the key is refused on that branch. A pending removal is discarded only by the running save that wrote it, on seeing its own rename fail; one left by a save that stopped first counts; every read counts it as committed, whatever the bytes at the path and whether or not the read can write, and only a write with the lock completes it. Two vault files with one vault id are refused outright whenever either file or either path's records are 4.0. At the counter limit a 4.0 vault is never unlocked by resetting marks, and the counter-limit path drops no removal. The loss recovery of rule 7 is the one path that starts from no records, as its message says. Every 4.0 write takes the lock set and needs a writable trust file; none is lockless. A lost or unreadable trust file refuses keyed operator loads, `MURK_TRUSTED_SIGNERS` loads, saves, merges and `murk trust` until the recovery, never loads silently; grant loads and `verify --signature-only` are unaffected. Recovery keeps the old bytes before writing and reads nothing back from them. A group deleted by a non-member while a member remains a recipient is accepted only by `murk trust` on a keyed load with trust records. Kinds never switch: a 3.x file at a 4.0 id and a 4.0 file at a 3.x id are refused on load and by `murk trust`; a keyless 3.x pin gets no new refusal from the upgrade (a keyed load without `MURK_TRUSTED_SIGNERS` needs `murk trust`, as in 0.15.5). `--shares-identity-with` is refused for 4.0. A valid trust file applies in full in every load mode, `MURK_TRUSTED_SIGNERS` included; a 4.0 path ignores 3.x retirement records. Every place of a vault id on a machine (each path, clone, worktree and git layout) reads and writes one trust file named by the id, and every 4.0 writer and every locked load holds that id's lock: a removal recorded at one place refuses a vault listing the key at every place, and concurrent writers in two clones lose no fact. While the witness exists, no place starts from empty records. At a place the records do not list, nothing is written to them unless the vault loads under them and passes the lineage check, or a person answers the place decision at a terminal; "different vault" leaves the trust file byte for byte unchanged, and `murk init --pq --from-copy` gives the copy a new id. A copy that shares accepted history, or diverges after its place is listed, is judged as the same vault (the stated limit): its signers and members become trusted at every place, the other vault's members it lacks are recorded as removed, and the marks move. `--from-copy` never lifts a removal without `--re-add`. Only a witness, a valid trust file or a marker for the id is 4.0 evidence; nothing else refuses a 3.x vault.
10. **Validation.** Live references are current recipients, and historical references are checked by type only. A grant revoke publishes and reloads, and its tombstone still refuses a stale live grant.
11. **Post-quantum.** Every stored age file has only `mlkem768x25519` stanzas besides one GREASE stanza at most, with a stanza count equal to its audience size, on load and before publish.
12. **Size.** No write of a 4.0 file by this release (save, keyed merge, keyless merge, conflicted merge, grant writes) publishes a file over 8 MiB.
13. **Values.** On a machine that accepted a group value, or its own private value, at a branch's mark, no load or keyed merge on that branch accepts an earlier value of that name, whoever signed it. On a member's machine, no group value changes in a vault that a non-member signed. No member's private value that another key wrote loads on the owner's machine. No keyed merge credits a group change from an epoch that this machine recorded as replaced.

---

## Security Model

**What murk protects against:**

- Repo leaks: `.murk` is safe to commit and useless without a private key.
- Accidental secret exposure: `.env` is never committed if `.gitignore` is set correctly.
- Private overrides: private secrets (motes) are encrypted only to their owner.
- A repo-writer replacing the vault. murk refuses these cases:
  - A vault signed by a key the writer listed as a recipient, unless its signer is trusted on this machine.
  - Another vault's file, by its id, unless both vaults were copied from one 0.13 vault and share it ([B4](#b4-vaults-from-murk-013)).
  - An older revision with a lower counter, on a branch where this machine has a counter mark.
  - An unsigned vault, when the loading key can sign or `MURK_TRUSTED_SIGNERS` is set. A key that cannot sign (ssh-rsa, hardware or plugin) loads it with a warning instead, once this machine has accepted the vault, and refuses one that adds a recipient, a grant or a group member this machine has not accepted (see [Trust](#trust), rule 1).
  - A vault whose id another tracked vault file in the checkout shares, and with `MURK_EXPECTED_VAULT` set, a vault it does not name.

  A murk 0.13 revision has no counter, so [B4](#b4-vaults-from-murk-013) states where murk refuses it.

**What murk does not protect against:**

- A compromised machine that holds your key. The normal key is a key file (`MURK_KEY_FILE`, written by `murk init`). `MURK_KEY` is the inline option.
- Historical access after revocation: old `.murk` versions remain in git history. Always rotate credentials when revoking.
- Fine-grained audit logging: use a secrets server for regulated environments.
- Malicious recipients: any authorized recipient can decrypt all shared secrets.
- A genuine revision from a stale fork with a higher counter, and a merge or cherry-pick that applies again a change ours already undid ([THREAT_MODEL.md](THREAT_MODEL.md#vault-signatures), what it does not prevent, items 8, 10 and 11). On a machine that recorded a removal, or saw a grant revoked, such a revision does not bring that member or grant back.
- An older murk component (0.15.2 or earlier) on the same machine: it does not check removal records or revoked grants, and its saves drop the vault's record of revoked grants.
- A process that runs as your OS user. It can read your key store and edit your trust pin. Only OS isolation contains it.

**Treat your key like your SSH private key.** Never commit it. Never share it. This holds for a key file and for `MURK_KEY`.

**Revocation is incomplete without credential rotation.** murk always warns about this.

### Scope

murk is appropriate for dev tooling and small teams. It is not designed for regulated environments requiring audit trails, key management infrastructure, or provable access controls.

---

## Appendix A: Implementation notes

**Signing module.** All signing and verification goes through one module (`src/signing.rs`: `VaultSigningKey::sign`, `VaultSigningKey::verifying_key`, `signing::verify`, `signing::checked_verifying_key`). A different scheme would therefore replace that module, not the trust logic. The ssh-ed25519 signing key is parsed from the OpenSSH private key because age does not expose the scalar, so murk re-parses the retained PEM with the `ssh-key` crate.

**Signed-message encoding.** `serde_json` is not a formal canonical encoding, and it does not need to be here. The same serializer both signs and verifies. The signed view holds only strings, integers, sorted maps, and lists (no floats or other ordering ambiguity). No second implementation has to reproduce these bytes. Its deterministic output is therefore sufficient, and a formal canonical form (CBOR/DER) would add nothing.

**Crate dependencies.** Main dependencies. `Cargo.toml` has the full list:

- `age`: encryption (the `age` crate from the rage project)
- `bip39`: recovery phrase generation
- `serde` / `serde_json`: serialization
- `clap`: CLI argument parsing
- `blake3`: keyed integrity hashing and signing-key derivation
- `ed25519-dalek`: vault signatures
- `ssh-key`: parses OpenSSH ed25519 private keys for signing
- `sha2`: the `<vault-hash>` in key paths, the `<hash>` in pin paths, key fingerprints, and legacy integrity hashes (backward compatibility)
- `jiff`: timestamps
- `colored`: terminal output
- `rpassword`: hidden input prompting

---

## Appendix B: Compatibility

These rules exist only for vaults, pins, key files and git settings written by older murk. Each is part of the specification while murk keeps it.

### B1. Format 2.x vaults

murk 0.13 and older only accept `2.x`, so they refuse a 3.x vault with "unsupported vault version" instead of reading its MAC as tampering. A 2.x vault still loads and verifies under its old MAC ([B2](#b2-mac-prefixes-before-v10)) and signed view 1 ([B3](#b3-signed-view-1)), and is rewritten as 3.0 on the next save (including a merge-driver merge that regenerates the meta). The exception is a murk 0.13 file read as history. It is read-only until `murk trust` accepts that copy ([B4](#b4-vaults-from-murk-013), Read-only copy).

murk ≤ 0.13 compared recipients as exact strings and could list one key twice (an SSH key with and without its comment), so a 2.x header may repeat a key. Such a header loads, `murk verify` reports it, `murk circle revoke` by either spelling removes every copy, and every save writes each recipient once in its canonical spelling.

Vaults written by early versions call the meta's `mac_key` `hmac_key`. murk still reads that name.

A 2.x vault still encrypted its meta to grants: a grant key reading one is refused until the operator saves it with 0.14 or later and re-mints the grant.

### B2. MAC prefixes before v10

On load murk accepts each prefix in this table. The older prefixes are accepted for vaults written before 3.0, each only when it covers what the vault carries ([Integrity](#integrity)):

| Prefix | Internal version | What it adds |
| ------ | ---------------- | ------------ |
| `sha256:` | v1 | Key names, shared ciphertexts and recipients, under unkeyed SHA-256. It does not cover scoped entries. |
| `sha256v2:` | v2 | Scoped entries. Still unkeyed SHA-256. |
| `blake3:` | v3 | The v2 inputs under a BLAKE3 keyed hash. It does not cover the schema. |
| `blake3v2:` | v4 | The schema: each key's description, example and tags. |
| `blake3v3:` | v5 | Lifecycle metadata: `created`, `updated`, `rotation_interval_days` and `expires_at`. |
| `blake3v4:` | v6 | Grouped ciphertexts and group definitions. |
| `blake3v5:` | v7 | Grant definitions. |
| `blake3v6:` | v8 | The policy, when one is set. |
| `blake3v7:` | v9 | Revoked-at markers. |
| `blake3v8:` | v10 | Header identity fields and agent blobs. The only prefix murk writes. |

Each older prefix was written only when the vault needed it, so older murk saves of simpler vaults used older prefixes.

### B3. Signed view 1

Vaults written before 3.0 carry a view-1 signature inside the meta, with `signer`, `v` (`1`), and `sig` (base64). murk now writes the signature to the top-level `sig` field instead and never writes one into the meta.

View 1 is a domain-tagged (`murk.vault.sig.v1\n`) canonical JSON serialization of a signed view covering `version`, sorted `recipients`, `schema`, `secrets` (all tiers), `policy`, `groups`, `grants`, `github_pins`, and the `signers` registry. It does not cover `vault_name`, `repo`, `created`, `vault_id` or `generation`. It excludes `sig` and the MAC/`mac_key`. murk still verifies view 1, only on a 2.x vault without a `vault_id` or `generation`, and replaces it with view 2 on the next save.

### B4. Vaults from murk 0.13

A view-1-signed vault (murk 0.13) has no `vault_id` or `generation`. These rules change [Trust](#trust) rules 3 to 8 for it, and the pin's `accepted_pre_upgrade` field exists for it.

- **Derived id.** The first save of a vault written by murk 0.13 or older derives `vault_id` from the vault's `created` and `vault_name` (`sha256("murk.vault_id.v1\0" ‖ created ‖ "\0" ‖ vault_name)`, first 16 bytes), so every copy gets the same id. Teammates who upgrade separately, or on different branches, therefore agree on the id. Where the file loads only as history and this machine has seen the vault in 0.14 form, that first save waits until `murk trust` accepts the copy (Read-only copy, below).
- **Two vaults copied from one 0.13 vault** (`cp .murk staging.murk`, say) derive the same id, so the id cannot tell them apart. A load then refuses the other vault's file only as a rollback or fork, when its counter is at or below this machine's mark on the branch, and accepts it when its counter is higher. The merge driver compares a side's counter with the ancestor's, not with the mark, so it can merge such a file in.
- **No counter.** The counter cannot judge a 0.13 vault. It is judged per branch, by whether this machine has a 0.14 mark there. On a git branch that is a mark above 0 for the branch in the pin. Every 0.14 save is numbered from 1, and a view-1 vault is always at generation 0. So a mark of 0 comes from accepting the 0.13 vault (or `murk trust` of one), and it does not count. Outside git it is the overall mark above 0, or a pinned `vault_id`. A detached HEAD has no mark.
- **Current only before 0.14 state.** A murk 0.13 vault counts as newer (a current load) only while the pin holds no 0.14 state (no overall mark and no `vault_id`).
- **Refused or history.** Where there is a 0.14 mark, a view-1-signed vault is refused: "vault .murk is in the pre-0.14 format, but this repository's vault has already been upgraded on this branch" (outside git: "…this vault has already been upgraded on this machine"). Everywhere else it loads as history if it passes every other rule. It may narrow the pin and never widen it, and it adds no mark or `vault_id`. The trusted-signer, signing-key, grant, removal and group rules all apply to it.
- **Another vault's 0.13 file.** In place of its missing `vault_id`, a 0.13 file is compared with the pinned one by the id its first 0.14 save would take. So another vault's 0.13 file is refused as another vault here too, as a load, a merge side and a merge ancestor. An unsigned 0.13 file is judged by that id too. Once the pin has a `vault_id`, another vault's unsigned or stripped 0.13 file is refused as another vault (not as unsigned or stripped). `murk trust` refuses to accept it at all ([B6](#b6-murk-trust-on-013-files)), so it is never re-signed under this vault's id.
- **Derived ids can collide.** A vault created by murk 0.14 (a random id) has no 0.13 history at all. Neither `created` nor `vault_name` is covered by the view-1 signature or the MAC. So a member of another vault, or two vaults created in the same second under the same name, can make that vault's 0.13 file derive this vault's id. On a branch with no 0.14 mark such a file is then READ as this vault's: its values load as this vault's. That read-side limit stays, but a write over it does not go through.
- **Marks are per branch.** One worktree's 0.14 save gives only its own branch a mark (rule 6). So after the upgrade is merged into a branch, that branch has no mark on this machine until this machine saves there. Until then an older 0.13 revision checked out on it still loads there, read-only.

**Read-only copy.** A murk 0.13 file that loads as history is read-only once this machine has seen the vault in 0.14 form (the pin holds a `vault_id` or a counter). It stays read-only until `murk trust` accepts that copy. The flow has five parts:

- **Refused writes.** Every write over such a file is refused: any save (`add`, `rm`, `rotate`, `edit`, `import`, `describe`, `circle authorize` and `revoke`, `group`, `policy`, `agent grant` and `revoke`, and the `add` and `describe` writes of the Python and Node bindings) and a keyed merge-driver merge where ours or theirs is such a file. The merge refusal writes nothing to the working file: git keeps ours, as in the generation-limit refusal (rule 9). A 0.13 ancestor with two 0.14 sides still merges, since none of the ancestor's content is written.
- **The refusal message.** It says that the vault `.murk` "is in the pre-0.14 format on a branch that hasn't taken the upgrade, and this machine hasn't accepted this copy, so it is read-only here" and that nothing was written. It then gives two ways out. One is to review the copy (`git log -p -- .murk`, `murk diff`), run `murk trust --vault .murk` to accept it, then retry. The other is to merge the upgrade from the default branch. On a detached HEAD it says to check out a branch first.
- **Accepting the copy.** `murk trust` on such a copy says it is read-only until accepted, asks, and records this exact copy for this branch in the pin (`accepted_pre_upgrade`, see [The pin](#the-pin)). That is all it records. At that moment the trusted set, the groups and the recorded removals stay as they are, so a member who joined after the copy was written is never recorded as removed. A real removal is still learned only from a vault this machine accepts as current. On a detached HEAD `murk trust` refuses, since there is no branch to record the copy on.
- **The next write.** It goes through and upgrades the file (3.0, numbered past the overall mark, with this vault's id), and the branch gets its 0.14 mark. That save is an own save. It changes the trusted set only by what it adds or removes itself, and it pins the groups the file it writes carries, which are the copy's. Narrower groups only make the group rule stricter. The save does encrypt to the copy's recipients, so review the copy before you accept it.
- **Limits.** Any change to the file makes it a different copy, read-only again. A pin written by murk 0.14.0 has no accepted copies, so those writes are refused until `murk trust`.

**Upgrading.** Every teammate needs 0.14. A 0.14 save writes a 3.0 vault with signed view 2, which 0.13 refuses as an unsupported vault version. On each machine the first load is refused once, with the current signer shown. The first 0.14 save adds `generation` and the derived `vault_id`, and gives its branch its first 0.14 mark (outside git, the overall mark is above 0 from then on). From then on, where that mark exists, this machine refuses the view-1-signed revisions. The refusal is per branch, not per repository: a branch that has no 0.14 mark yet still loads its committed 0.13 vault, as history, which may narrow the pin and never widen it.

To write on a branch before merging the upgrade, run `murk trust` there first. The next save then writes a 3.0 vault numbered past the overall mark, takes the pinned `vault_id`, and gives that branch its 0.14 mark. A view-1 vault on that branch is refused from then on. A pin written by murk 0.14.0 has no accepted copies, so the first write over a 0.13 file on such a machine needs `murk trust` too. CI needs `MURK_TRUSTED_SIGNERS` in the trusted-signer entry format. The upgrade steps for a team (review, accept, first save on the default branch, commit, merge into the other branches) are in [Upgrading to 0.14](https://murk.interrupted.sh/guides/teams/#upgrading-to-014).

### B5. Merges with 0.13 inputs

**A pre-0.14 ancestor.** An unsigned ancestor is not an authority (see [Keyed merge](#keyed-merge)). So when ours or theirs is a 0.14 vault, a merge over an unsigned pre-0.14 ancestor is two-way: every difference conflicts, and the merge keeps ours and signs nothing. A two-way merge with no differences (its content equals ours) is clean, and the merging key signs it. A forged pre-0.14 ancestor, for example the parent of a commit that a teammate cherry-picks or rebases, therefore cannot set values back.

When ours and theirs are both 0.13 files (no `vault_id`, `generation` 0), the merge is three-way over the ancestor as it is. A side's counter is not compared with it, since it has none.

**A 0.13 side.** A side written by murk 0.13 (no `vault_id` and no `generation`) carries no authenticated identity or order. The driver judges it like a load of it on the branch being merged into ([B4](#b4-vaults-from-murk-013)).

- Where that branch has a 0.14 mark, the side is refused. Outside git it is refused where the pin holds a `vault_id` or a counter. It could be an older signed revision, or another 0.13 vault of the team, committed on a branch forked from 0.13 history. Its intended change has to be made again with murk after merging.
- Elsewhere the side is pre-0.14 history, but it is still refused when it changed the vault and the other side was written by 0.14.
- A side with only one of the two fields is judged against any 0.14 state in the pin, not the branch's mark. It is refused when the pin holds a `vault_id` or a counter. Like a 0.13 side, it is also refused when it changed the vault and the other side was written by 0.14.
- A side with a `vault_id` other than the pinned one is refused as another vault.
- Both sides may lack a `vault_id` only when the whole merge is 0.13 history and the branch merged into has no 0.14 mark (outside git: the pin holds no `vault_id` or counter).
- Once the pin holds a `vault_id` or a counter, a 0.13 side that this machine has not accepted on that branch is refused too, because it is read-only ([B4](#b4-vaults-from-murk-013), Read-only copy, which also covers the 0.13 ancestor case and what the refused merge writes).
- Before the pin holds either, and for a copy the user accepted with `murk trust`, the driver cannot tell an older 0.13 revision from a newer one. A branch that commits an older 0.13 file then merges cleanly and sets values back.

When the driver refuses a 0.13-era side (the cases above), review it on that branch and re-sign it there with `murk trust`, or redo its change after merging.

### B6. `murk trust` on 0.13 files

- **A murk 0.13-signed vault refused as pre-0.14.** `murk trust` re-signs it with the key you run it with, as for an unsigned or stripped vault, and prints the refusal's first line as its summary. It first records only that copy's fingerprint (`accepted_pre_upgrade`), and the save that follows is an own save ([B4](#b4-vaults-from-murk-013), Read-only copy).
- **A read-only murk 0.13 copy.** A murk 0.13 vault that loads as history on a branch with no 0.14 mark, once this machine has seen the vault in 0.14 form, is read-only there. `murk trust` handles it differently: it re-signs nothing, because the next write upgrades the file ([B4](#b4-vaults-from-murk-013), Read-only copy).
- **An older murk 0.13 copy accepted for another reason** (it is signed by a key this machine did not trust yet, say), after this machine saw the vault in 0.14 form. The acceptance adds what the user accepted: the copy's signer and recipients become trusted. It narrows nothing. Members who joined after the copy was written stay trusted, nobody is recorded as removed, and the pinned groups stay.
- **Another vault's 0.13 file.** A 0.13 file that derives another vault's id is refused as another vault before it is refused as pre-0.14, so `murk trust` never re-signs it under this vault's id. Accepting a signed one as another vault pins the id that file derives. An unsigned or stripped 0.13 file is the exception, and it is judged by that id too. Once the pin has a `vault_id`, another vault's is refused as another vault (not as unsigned or stripped), and `murk trust` refuses to accept it at all ("an unsigned pre-0.14 file of another vault can't be accepted as this one").

### B7. Pins written before 0.14

- A murk ≤ 0.13 pin was written trust-on-first-use from unverified vaults, so murk keeps only its `was_signed` bit.
- Pins written before 0.14 have no `added_by`, so their entries count as independently confirmed, and a machine still on such a pin can vouch for them.
- A removal recorded before `removed_on` existed applies on every branch.
- A pin written by murk 0.14.0 has no accepted copies ([B4](#b4-vaults-from-murk-013), Read-only copy).

### B8. `diff` of pre-0.14 revisions

An unsigned revision from before 0.14 (no vault id) is shown with a warning that its integrity rests on git. Under `MURK_STRICT` it is refused, unless your key cannot sign and `MURK_TRUSTED_SIGNERS` is unset.

### B9. Grant key files and grants from older murk

- A key file from before 0.14 has no anchor lines, so a grant load with it is refused with the anchor message ([A grant load](#a-grant-load), step 1), unless `MURK_TRUSTED_SIGNERS` is set.
- A key file without `murk-grant-expires` (minted before murk wrote it, or a bare `AGE-SECRET-KEY-1` line) is bounded by the record alone. murk warns once per process that the key file does not bound the grant and should be re-minted.
- A grant minted before `anchors` were recorded has an empty `anchors` list. Revoking any recipient revokes it ([Agent grants](#revoking-a-recipient-revokes-the-grants-that-trust-it)).

### B10. GitHub pins written before 0.14

Pins written before 0.14 hash the key text instead of the decoded key blob. They are still matched and are rewritten on the next `authorize`.

### B11. Merge-driver lines from before 0.14

A driver configured before 0.14 has no `%P` and falls back to `.murk`: its trust pin and its stored key, so a vault with another name and its own key merges without a key unless `MURK_KEY` or `MURK_KEY_FILE` is set. Without PATH, the driver warns that the line is old, says "the file git is merging" instead of a name, prints `<file>` in commands, and labels the markers `ours` and `theirs`. `murk setup-merge-driver` replaces the line.

### B12. `rotate --list --json` before 0.14

Before 0.14, `murk rotate --list --json` printed the `reason`-tagged `issues` array alone. It now prints `{"verified": bool, "issues": [...]}`. The array moved under a key because the `verified` flag has to be present when no key needs rotating. An empty array has no element to carry it, and `[]` is exactly what a header stripped of its flags produces. Consumers that iterated the old top-level array read `.issues` instead.
