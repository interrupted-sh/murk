# Threat Model

This document describes murk's security properties and limits. It is for anyone evaluating murk for team use. Read it before you trust it with production credentials.

murk is pre-1.0 software and has **not been independently audited**. If you find a vulnerability, see [SECURITY.md](SECURITY.md) for how to report it privately.

This document is also murk's assurance case. The sections from [What murk protects](#what-murk-protects) to [Key compromise scenarios](#key-compromise-scenarios) hold the threat model. [Trust boundaries](#trust-boundaries) is one of them. It shows what is public and what is encrypted. [Cryptographic properties](#cryptographic-properties) lists the primitives and formats. [Secure design principles](#secure-design-principles) and [Common implementation weaknesses](#common-implementation-weaknesses) hold the arguments for a secure design and against common weaknesses. Code references in those two sections are paths from the repository root, with the function name.

## Glossary

These terms have one fixed meaning in this document.

- **age**: the open-source encryption tool that murk uses for all encryption and decryption ([age](https://age-encryption.org/)).
- **Vault**: the `.murk` file that you commit to git. It is one JSON document, partly plaintext and partly encrypted.
- **Header**: the plaintext part of the vault. Anyone with read access to the repository can read it.
- **Secret name**: the name of a secret, such as `DATABASE_URL`. Commands write it as `KEY`. This document uses "key" only for cryptographic keys.
- **Recipient**: a public key that the vault encrypts secrets to. It is an age key (`age1…`), an SSH public key or a hardware (age plugin) key. The header lists every recipient.
- **Key file**: the file that holds a recipient's secret key. `murk init` writes it to `~/.config/murk/keys/`. murk reads a key file only when `MURK_KEY_FILE` names it. `MURK_KEY` holds the secret key itself.
- **Operator**: the person who runs murk with their own recipient key, as opposed to an agent.
- **Agent grant**: a temporary identity that `murk agent grant` makes for an AI agent. It reads only the secrets in its scope (`--only`) until its time to live (TTL) ends. The header lists its key as a recipient.
- **Shared layer** (`everyone`): the secrets that the vault encrypts to every recipient except agent grants. Every such recipient can read them.
- **Private secret** (mote): a secret that the vault encrypts to one recipient only. No other recipient can read it. On the CLI it is the `me` tier (`--group me`).
- **Group**: a named set of recipients, such as `prod`. The vault encrypts a secret assigned to a group only to that group's members.
- **Schema**: the header's metadata about each secret: its description, example, tags and dates. It holds no secret values.
- **Policy**: the optional agent allow-list of tags in the header (`murk policy set --allow-tag`).
- **MAC**: a BLAKE3 keyed hash over the vault's contents. It detects corruption. Every recipient except agent grants holds the MAC key.
- **Meta**: the encrypted meta blob in the vault. It holds the MAC key and the data that the header does not show, such as recipient display names and group membership. Every recipient except agent grants can decrypt it.
- **Signer**: a recipient whose key signs the vault when it saves. age keys and `ssh-ed25519` keys can sign. `ssh-rsa` keys and hardware keys cannot.
- **Verifying key**: the Ed25519 public key that checks a signature. An `ssh-ed25519` recipient is its own verifying key. An age recipient has a separate one.
- **Fingerprint**: how murk shows a verifying key for a human to compare. It is `SHA256:` and the unpadded base64 SHA-256 of the verifying key, the `ssh-keygen -l` form.
- **Signer registry** (`signers` in the meta): the list that maps each age recipient to its verifying key.
- **Trusted signer**: a signer that a machine accepts. It is a non-grant recipient of the last vault this machine accepted, or a signer listed in `MURK_TRUSTED_SIGNERS`.
- **Save counter** (`generation` in the header): a number that each save raises. The MAC and the signature cover it.
- **Vault id**: a random 16-byte id (32 hex characters) that `murk init` writes to the header. A vault upgraded from murk 0.13 gets one derived from its creation time and name instead. A machine uses it to refuse another vault's file.
- **Trust pin**: a file on each machine, outside the repository, that records what this machine trusts for one repository. It holds the trusted signers and their verifying keys, the vault id and the highest save counter per git branch (the mark). It lives in `~/.config/murk/signer-pins/`.
- **Mark**: the highest save counter this machine accepted for a git branch, kept in the trust pin. A vault numbered below the mark is refused as rolled back. A branch this machine never accepted has no mark.
- **Trust on first use**: accepting a key the first time you see it, with no earlier record to compare it with.
- **Out of band**: through another channel than the repository, such as a call or a chat with the person.
- **Post-quantum vault**: a vault in format 4.0, which `murk init --pq` will create (draft, SPEC.md "Post-quantum vaults"). Every member and every agent grant has a post-quantum age key (`age1pq1…`), and members sign with ML-DSA-44.
- **Audience**: the set of recipients that may read a ciphertext: every recipient except agent grants (`shared`), one group's members, or one recipient (private, or one grant).
- **Audience key** and **epoch**: in a post-quantum vault, the random 32-byte key that seals every value of `shared` or of one group, and the random id made with it. The key is wrapped with age once for each member of the audience. Any change of the audience's members makes a new key and a new epoch. A private value and everything written to an agent grant are age files to that one recipient instead, so an operator can write them with the recipient's public key alone.
- **Recipient fingerprint** and **signer fingerprint**: in a post-quantum vault, the SHA-256 names of a member's recipient key and of their ML-DSA-44 verifying key. The signer registry maps the first to the second, and a machine believes that pair under the same rules as a 3.0 registry entry.
- **Key bundle**: what a new member hands over to join a post-quantum vault: their recipient key and verifying key, signed with that verifying key.

## What murk protects

**Secrets at rest in git.** The `.murk` file is designed to be committed. Every secret value is individually encrypted with [age](https://age-encryption.org/) (X25519 + ChaCha20-Poly1305). Anyone with read access to the repository cannot decrypt values without a recipient's private key.

**Secrets in transit via git.** Values are encrypted before they ever reach git, so pushing or pulling over any transport (HTTPS, SSH, or unencrypted) never exposes secret values.

**Cross-value integrity (tamper-evidence).** A BLAKE3 keyed MAC inside the encrypted meta blob binds the independent age ciphertexts together. It covers:

- every secret name and all encrypted values (shared, grouped and private)
- the recipient set
- the vault's schema, group definitions, grants, policy and revocation markers
- the per-grant agent blobs
- the header identity fields (since vault format 3.0): vault name, repo URL, creation time, vault id and save generation.

The MAC is mandatory whenever the vault holds secrets, and it catches accidental corruption and naive tampering. On a vault with no signature (a team entirely on `ssh-rsa` or hardware/plugin keys, which cannot sign), the MAC is the only tamper-evidence murk itself provides, and git remains the anchor.

The MAC alone is **not** a defense against a deliberate attacker with write access to the repo. Its key lives in the meta blob, and age encryption needs only the recipients' *public* keys (which sit in the plaintext header). So anyone who can write the file can mint a fresh MAC key, recompute a valid MAC over tampered content, and re-encrypt the meta blob. age gives you confidentiality, not authentication of who produced a ciphertext.

**Authorship integrity (signatures and trust).** To close that gap, murk signs the vault with the writer's key (see [Vault signatures](#vault-signatures) below). A machine accepts a vault only when its signer is a key **this machine trusts**. That key is recorded in a local trust pin outside the repo, or given in `MURK_TRUSTED_SIGNERS`. A signature alone is not enough: the vault chooses its own recipients, so a repo-writer can list their own key and sign with it. What protects is the pinned set of trusted signers. The MAC remains as a fast corruption check.

**Per-recipient secrets.** Private secrets (motes) are encrypted to a single recipient's public key. No other recipient, authorized or not, can decrypt them.

## What murk does not protect

These are not bugs. They are the edges of the design. Know them before you rely on murk.

### Non-goals

murk does not try to protect against these, or protects against them only in part.

**Compromised machines.** If an attacker gets access to a machine where the secret key lives (`~/.config/murk/keys/`, in memory, or in an environment variable), they can decrypt every shared secret and any private secret belonging to that key.

**Future quantum computers.** Every vault in format 3.0 or older is encrypted to keys that a future quantum computer could break. These are age keys (X25519), SSH keys, including the keys that `github:USERNAME` fetches, and hardware or plugin keys. An attacker can record a copy of the vault now and decrypt it later. Every clone, fork, mirror, backup and old commit is such a copy. The copy stays exposed after you change keys, revoke a recipient, re-encrypt the vault or rewrite history. So rotate long-lived secrets at their source eventually. SSH keys have no post-quantum path. A post-quantum vault (format 4.0, planned, see [Post-quantum vaults](#post-quantum-vaults)) protects only what is written to it: a vault moved to post-quantum keys with `murk circle migrate` (specified, not built) keeps its 3.x history, and a secret moved into a post-quantum vault stays exposed in the old revisions until it is rotated at its source. Signatures are not exposed in the same way: to forge one, an attacker needs a working quantum computer at that time. `murk verify` shows the exposure of each kind of stored ciphertext. See [Post-quantum exposure](https://murk.interrupted.sh/concepts/post-quantum/).

**Secret names are public.** The `.murk` header stores secret names, descriptions, and examples in plaintext. Anyone with repo access knows you have a `STRIPE_SECRET_KEY` or a `DATABASE_URL`. That is a deliberate trade-off. It is what lets `murk info` work without a key and keeps git diffs readable. If your threat model requires hiding *what services you use*, murk does not address that. The `--example` option of `murk add`, `murk generate`, `murk import` and `murk describe` writes into this public header, so give it a made-up value, never a real one.

**In-memory secret exposure.** Zeroization is best-effort. What murk does:

- Decrypted secret values are wrapped in `zeroize::Zeroizing<String>`, so murk wipes the plaintext from memory when the wrapper drops.
- The secret key uses age's `SecretString`, which zeroizes the same way. Key files are read into a zeroizing buffer. Commands borrow the key from the `SecretString` instead of copying it. The vault's MAC key is zeroized in the decrypted meta.
- Decryption sizes its output buffer once, so it never reallocates and leaves a partial copy of the plaintext behind.
- On Linux the CLI also marks itself non-dumpable, so another process of the same user cannot attach a debugger to it or read its memory or environment through `/proc` (`deny_same_user_inspection` in `src/hardening.rs`).

What it cannot reach:

- Transient buffers inside age's decryption path, the shell-escape output from `murk export`, `serde_json` serialization (including the value the MCP `murk_get` tool returns), and OS-level copies (stdout, child process environments, swap, core dumps) can still retain plaintext.
- murk does not lock memory with `mlock`, so it can be swapped out.
- On macOS and Windows a same-user process with debugging rights can still read a live murk's memory. murk does not use macOS's `PT_DENY_ATTACH`, because it only stops a debugger that cooperates.

If your threat model includes swap forensics or memory dumps of live processes, treat decrypted values as recoverable.

**Library bindings (Python/Node) and the FFI boundary.** The bindings hand plaintext to a host runtime, and murk's zeroization cannot follow it there.

- On a **read** (`get`/`export`), the decrypted value is copied out of `Zeroizing<String>` into a native host string (a Python `str`, a V8 `String`). The host's garbage collector owns that string and frees it on its own schedule. murk never gets to wipe it.
- On a **write** (the `add` and `describe` writes of the Python and Node bindings), the exposure is sharper. The caller builds the plaintext as a host string *before* calling murk, so it already lives in GC-managed memory. It is then copied across the FFI boundary into a Rust `String`, and neither side zeroizes it. The plaintext originated in your process, not in murk's decryption path, and lingers under the GC's control.

This is inherent to moving secrets across a language boundary. Build write values as late as possible, pass them straight in, and keep no long-lived references.

The bindings otherwise inherit every guarantee enforced in the library load/save path (agent policy, grant TTLs, the trust check, the keyed MAC). A vault the CLI refuses, the bindings refuse with the same message. The leak is memory hygiene, not access control.

The bindings apply the same trust rules as the CLI on every call that reads the vault, with the CLI's messages. A refused or tampered vault raises `murk.TrustError` in Python and throws an `Error` with code `MURK_TRUST` in Node. Warnings about an accepted vault are exposed as `vault.warnings`. There is no option to skip the check.

**Historical access after revocation.** Revoking a recipient re-encrypts the shared values going forward, and the group values the revoker can read. It cannot re-encrypt a group value held by a group the revoker is not in. That value keeps the revoked recipient in its current ciphertext until a member of that group rotates it. Old `.murk` versions also stay in git history exactly as they were. The revoked recipient can still decrypt any version they previously had access to. Always rotate credentials after revocation. murk warns about this at revoke time.

**Post-revoke rotation tracking.** Revoking a recipient re-encrypts going forward, but old `.murk` versions in git stay readable with the revoked key, so the exposed values still have to be rotated to actually cut access. When rotation is deferred at revoke time, murk stamps each exposed secret with a `revoked_at` marker in the plaintext header.

- `doctor` flags the marker until a value write clears it. So the obligation survives a declined prompt and stays visible without a key.
- The keyed MAC (`blake3v7:` and every later prefix) covers the marker, so a keyed load catches an attacker clearing it. A keyless read is unverified (see **Keyless reads of the header are unauthenticated** below).

This is a hygiene reminder, not enforcement. It does not and cannot rotate the underlying credential at its provider, and the revoked key keeps working against git history until you do.

**Fine-grained access control.** Every recipient except agent grants can decrypt every *shared* secret. Anything in the shared layer (`everyone`) is readable by all of them. Named recipient groups narrow that. A secret assigned to a group is age-encrypted only to that group's members. So a leaked member key exposes only the groups it belongs to (plus the shared layer), not the whole vault. age enforces this cryptographically. The keyed MAC (`blake3v4:` and every later prefix) covers group membership, so nobody can alter it undetected. Limits:

- Group *names* and which secret belongs to which group are plaintext in the header. Only membership is hidden, in the encrypted meta.
- Managing a group requires being a member of it (you cannot re-encrypt what you cannot read). So does changing a group's values, and a recipient's personal override is written only by that recipient.
- The historical-access caveat above applies per group too: removing a member re-encrypts going forward, but old `.murk` versions in git remain readable, so rotate.

**No admin role (flat trust).** murk has no admin role. Every recipient except agent grants can add and remove recipients (including the vault's creator), create groups, manage the groups they belong to, set the policy and mint grants. Group-only and personal values stay protected from recipients outside the group. Changes are attributable through vault signatures (keys that cannot sign, such as hardware keys, rely on signed git commits).

**Keyless reads of the header are unauthenticated.** The MAC and signature need a key. So `murk ls`, `info`, `circle`, `skeleton`, `agent plan`, `policy show` and `doctor`'s rotation check read the plaintext header without verifying it. Anyone who can write the repository can delete an `expires_at` or `revoked_at`, strip the agent policy, or edit a description, and these commands present the result as fact.

- They print `warn unverified header` when run without a key.
- A run with a key does not check the header either, because these commands do not load the vault.

`murk rotate --list` is the exception.

- With a key it verifies the vault (MAC, signature, trust) before reporting, so an edited header fails the command.
- Without a key it labels its result `verified: false` (`--json` prints `{"verified": …, "issues": […]}`), and `MURK_STRICT` refuses it.

A CI gate that depends on rotation state should run `rotate --list` with a key or a grant key, or under `MURK_STRICT`. It must not treat `doctor` or `ls` output as authenticated.

**Audit logging.** murk has no built-in audit trail beyond git history. It does not log who decrypted what, or when. For regulated environments that require provable access controls, use a dedicated secrets server.

**Admin-change accountability (agents and otherwise).** murk does not commit for you. Once you commit each administrative change to the `.murk` file, **git history is the admin audit trail**. These changes all appear in `git log -p -- .murk`:

- creating or revoking an agent grant
- setting or clearing a policy
- authorizing or revoking a recipient
- rotating a value after an agent session.

Git attributes each one to the commit author (and cryptographically signs it if you use git commit signing).

What the history shows:

- Recipient keys and the policy block are plaintext there.
- A grant shows up as a new recipient key and new scoped ciphertexts. Those show which secrets that key can read.
- Only a keyholder can read the grant record (name, scope list and TTL) with `murk agent ls`. The issuer is recorded in the encrypted meta, but no command prints it.

`murk diff` is the review tool:

- It shows recipients added and removed, signer and signing-key changes, policy, grant and group-member changes, and which secrets were added, removed or changed (their values only with `--show-values`).
- It verifies the MAC and signature of both revisions.
- On a machine with a trust pin or `MURK_TRUSTED_SIGNERS`, it also refuses an old revision whose signer this machine never trusted (see Complete mediation under [Secure design principles](#secure-design-principles) for the exact rules).
- On a machine with neither, it shows the old revision under a "not trusted on this machine" warning, and `MURK_STRICT` refuses that.
- It shows a working vault this machine has not trusted yet with a warning, because `diff` is the review step before `murk trust`.

`git diff -- .murk` remains the raw view of the file.

murk deliberately does **not** keep a second event log inside the vault. It would duplicate git and could drift from it. The integrity MAC also uses a key that every recipient shares, so any keyholder could forge entries. Such a log would be weaker than git on attribution, not stronger.

What cannot be audited at all:

- Secret *reads* on a developer's machine (murk cannot see them).
- Any action taken with age directly or an old murk binary.

The vault signature names only the recipient who wrote last, not who made each change. Per-change attribution comes from git commit identity. A signed per-change log would need new design, which murk has deferred until a concrete requirement exists.

### Agent feature limits

These limits apply to the agent features: grants, `agent exec`, output masking, the agent access policy and the MCP server.

**Agent grants.** `murk agent grant` mints an ephemeral age identity and gives it read access to a fixed set of secrets (`--only`) without ever exposing the operator's own key.

What a grant can read:

- The agent is not a recipient of the encrypted meta blob, and it is deliberately excluded from the shared layer.
- It can decrypt only its own grant record (an `agents` blob encrypted to its key alone) and the private values granted to it. age enforces this cryptographically.
- It cannot check the MAC, so it trusts a vault only by its signature, against the signers named in its key file (see [Vault signatures](#vault-signatures)).
- Grant metadata (scope, TTL, issuer) lives in the encrypted meta, and the keyed MAC (`blake3v5:` and every later prefix) covers it, so nobody can alter it undetected.

A grant key file that survives a revoke keeps trusting the revoked signer.

- When `circle revoke` removes a signer, it revokes every grant whose key file trusts that key (or whose trusted signers were not recorded). It also deletes murk's own copy of that key file.
- A copy elsewhere (written with `--out`, handed to the agent host, or made on another operator's machine) still accepts a vault signed by the revoked key, including one that carries the grant. The agent then reads that signer's values.

A key file carries its grant's name and expiry (`# murk-grant-id:` and `# murk-grant-expires:` lines, written at mint and on `--renew`).

- The grant then ends at the earlier of that expiry and the one in the vault's grant record.
- A record naming another grant is refused. So a copy stops at the TTL it was minted with, even if the revoked signer writes a record with a later expiry.
- A key file without those lines (minted by an older murk, or passed as a bare `AGE-SECRET-KEY-1` line) falls back to the vault's record alone, which the revoked signer can extend. murk warns once to re-mint it.
- A malformed or repeated line is refused.
- The expiry bounds every copy of the file, not its holder: whoever can edit a copy can delete the line. Delete every copy of the key file and re-mint the grant.

Limits to understand:

1. The agent learns only its own grant record, not recipient display names, group membership or other grants. It still sees the plaintext header, including every recipient key and which recipient keys hold private ciphertexts for which secrets.
2. **The TTL is enforced at read time, not cryptographically.** murk refuses to read a value with an expired grant on every value read (get, exec, MCP get and exec, bindings). `murk agent plan` reads no values and needs no key, so it keeps listing every schema entry's secret name, description, example and tags (filtered only by `--tag`) after expiry. It judges expiry by the earlier of the vault's grant record and the key file's own expiry line, and `agent ls` flags it. A running MCP server re-checks expiry on every tool call, so after expiry `murk_plan`, `murk_get` and `murk_exec` all fail and `murk_plan` lists no names. age keys cannot self-destruct, and old `.murk` versions stay readable in git, so a leaked grant key works against history with raw age until `agent revoke` plus rotation.
3. The ephemeral key is a bearer credential: whoever holds the key file has the access. murk does not contain an agent that runs as your OS user. Such an agent can read `~/.config/murk/keys` and the trust pins directly and bypass murk entirely, so run agents in a sandbox, a container, or under a separate user. murk takes its key only from `MURK_KEY` and `MURK_KEY_FILE`, in every context. The key resolver never looks for a stored key. So an agent that unsets `MURK_AGENT`, `MURK_STRICT`, `MURK_KEY` and `MURK_KEY_FILE` has no key and cannot decrypt, unless it loads the `.env` pointer (`source .env`) or runs `murk init` in a plain shell. `murk init` writes that pointer and prints the export line. `murk init` and `murk agent check` only check whether a stored key exists. They never read it. Under `MURK_AGENT` or `MURK_STRICT`, `murk init` names no path and writes nothing when it stops at a key that is stored for the vault but not loaded. With no stored key, it still makes and stores a new key and prints its recovery words, though it names no path and writes no `.env`. So a person runs the first `murk init`, not an agent. An agent can unset those variables too. 0.16 removed the stored-key lookup. Before 0.16 that agent decrypted as the operator through the stored key, and it could print the operator's recovery words with `murk recover`. What remains: an agent that runs as the operator's OS user can read `~/.config/murk/keys` or the checkout's `.env` itself and set `MURK_KEY_FILE` to the key. An agent launched from a shell that already exports `MURK_KEY_FILE` (for example through direnv) inherits the operator's key. murk cannot stop either. The boundary is OS isolation: a separate OS user, a container or a sandbox that cannot read `~/.config/murk/keys` or `.env`. A grant is a scope, not a containment boundary, against a same-user agent. `murk agent check` reports whether the operator key is reachable from the current environment, but a pass is not proof of isolation. Also, `murk agent exec` run with a grant key, which injects secret *values* into a child process and hands the agent no key at all, is the safest pattern where it fits.

**`agent exec` and the operator's key.** `murk agent exec` decrypts in the parent process, before it marks the child as an agent context. Before 0.16 an agent shell with no `MURK_*` set resolved the operator's personal key from `~/.config/murk/keys`. Then the tag allow-list was the only gate: no grant, no TTL. 0.16 removed that lookup, so a shell with no `MURK_KEY` or `MURK_KEY_FILE` has no key, unless it loads the `.env` pointer (`source .env`) or runs `murk init` in a plain shell. `agent exec` still fails closed on any key that is not an agent grant:

- Once the vault is open, and before it resolves any secret, it refuses any key that is not a grant, such as an exported `MURK_KEY` or `MURK_KEY_FILE` that names the operator's key. It decides by the key's identity, not by where the key came from.
- With no key configured, the vault does not load.

The operator can lift the refusal with `--allow-operator-key`. The flag means a full recipient's key in `MURK_KEY` or `MURK_KEY_FILE`, such as the operator's own. It prints a warning on every run that uses a non-grant key.

This is a check in the murk binary. An agent that can read `~/.config/murk/keys` or the checkout's `.env` can set `MURK_KEY_FILE` to the operator's key and pass the flag itself. Harnesses should require confirmation for `--allow-operator-key`, and OS-level isolation remains the boundary.

**Output masking.** `murk agent exec` and the MCP `murk_exec` tool replace each injected value in the command's stdout and stderr with `***NAME***`, where NAME is the secret's name. Masking matches raw bytes, longest value first. Values under 4 bytes are not masked. To mask, `agent exec` supervises the child instead of `exec`-ing it, so murk holds the injected values (zeroized on drop) in memory for the child's lifetime.

This is an accident guard, not a security boundary. Masking catches an `env` dump or a debug line, not a determined command. An encoded, transformed, partial, or file-written value is not caught, nor is one split between the two streams. A command that wants to leak a value it was handed can.

**Agent access policy.** `murk policy set --allow-tag TAG` records a tag allow-list in the plaintext header. In a 3.x vault the MAC covers it; a 4.0 vault has no MAC, and its signature covers it. Either way, a keyed load catches it being stripped or weakened. A keyless read is unverified (see **Keyless reads of the header are unauthenticated** under [Non-goals](#non-goals)). In agent mode (`agent exec`, `agent grant`), a secret can be injected or granted only if it carries an allowed tag. Anything else is refused, with no override flag. A save that tightens the policy or changes a tag, and every later save and keyed merge, takes the keys the policy no longer allows out of each grant, with the grant's copies, and names each key a grant lost that still holds a shared or group value (a leftover copy of a key with no value left goes without a line). A key the grant held then owes a rotation, since the agent saw its value, unless the same save replaced the value the grant could read.

This is explicitly NOT access control. It is a machine-enforceable guardrail. Its scope and limits:

- It constrains the *murk binary*. It does nothing against a human insider using age directly, or an older murk build that predates the policy MAC version.
- A murk release from before the cut ignores the policy when it saves a vault. A teammate on one keeps encrypting new values of a key to a grant the policy shuts out, while the grant still holds the key, until a current murk saves the vault.
- It gates what reaches agents, not what recipients can decrypt.
- It travels with the repo, so the same constraint applies in CI.

The value is keeping production secrets out of agent reach by accident, or by a misbehaving agent that asks for them. Merging two branches that changed the policy differently raises a conflict rather than silently picking one side.

**Agent MCP server.** `murk mcp` exposes secrets to AI-agent harnesses over the Model Context Protocol on a local stdio pipe, not a network listener. It uses the same checks as every other agent path:

- It refuses to start unless the loaded identity is a scoped grant with `MURK_AGENT=1`, so it can never serve the operator's full read scope.
- `murk_plan` and `murk_get` are limited to the secrets the grant may read and the agent policy allows. They fail closed on anything else.

`murk_exec` (running a command with scoped secrets injected) is off by default and enabled only with `--allow-exec`. `only` bounds the injected *secrets*, but the command itself runs as the server's user with its filesystem and network access. So it is a guardrail, not a sandbox. As with `agent exec`, the real containment boundary is the OS: run the server (and the agent) under a separate user or container.

## Vault signatures

murk signs the vault so that a change by someone with write access to the repo is detectable. It anchors *which* signers count in state the repo cannot write. SPEC.md (Signatures, Trust) has the exact rules.

**Signing.** On save, a signing-capable writer signs the vault file with its `sig` field left out (signed view 2), and stores the signature in the plaintext header (`sig`). That covers every header field (the vault format version, vault id, save counter, vault name, repo URL, creation time, recipients, schema and policy), every ciphertext, and the encrypted meta. Groups, grants, GitHub pins and names are covered through the meta ciphertext.

- **age keys** sign with an Ed25519 key derived from the age key through a domain-separated BLAKE3 KDF, as in 0.13, so the recovery phrase recovers it too. Its verifying key cannot be computed from the `age1…` recipient, so the writer publishes it in the signer registry (`signers` in the encrypted meta).
- **ssh-ed25519 keys** sign with the key itself. The verifying key is in the `ssh-ed25519 …` recipient string.
- `ssh-rsa` and hardware/plugin identities cannot sign (age exposes no signing scalar for them), so their saves are unsigned.

A **present-but-invalid** signature fails the load as tampering. A vault last written by murk 0.13 or earlier carries a v1 signature inside the meta. It does not cover the vault name, repo URL or creation time, and murk replaces it with view 2 on the next save.

**Strict verification.** murk checks every signature with strict Ed25519 verification (`verify_strict`, which also refuses a small-order `R`). Every verifying key passes one check (`checked_verifying_key` in `src/signing.rs`). It refuses non-points, non-canonical encodings (a second spelling of one key) and small-order keys. Without it, a forged signature under a weak key such as the identity point would verify for any message.

What happens to a key that fails the check:

- A signer registry carrying such a key fails the load as tampering before any trust decision, so nothing from it is pinned.
- A signature by a weak ssh-ed25519 signer never verifies, so that load fails as tampering too.
- A trust pin can already hold a 32-byte key that is weak, non-canonical or not on the curve (a `signers` entry, or an ssh-ed25519 key in the trusted set). murk ignores it with a warning that names the pin file, and drops it on the next pin write.
- A pin value that is not a 32-byte key is left alone, because it never verifies a signature.
- A key that fails this check in `MURK_TRUSTED_SIGNERS` or in a grant key file's anchor line is an error naming that source.

*Gap:* keys with a torsion component that are not small-order are still accepted as verifying keys. Strict verification defeats the small-order-`R` forgery they would enable, but murk does not reject them outright the way it rejects such recipients.

**Trust.** murk runs these checks on every keyed load: the CLI, the MCP server, the bindings, and write commands (which load first). Before each tool call the MCP server checks whether the vault file changed, and checks and loads it again when it did. A binding checks when it loads, and a loaded `Vault` object keeps that state until the next load ([SPEC.md, Bindings](SPEC.md#bindings)). murk checks the vault against the local trust pin (`~/.config/murk/signer-pins/`, one per repository and shared by its worktrees) or `MURK_TRUSTED_SIGNERS`:

- The signer must be a trusted signer: one of the non-grant recipients of the last vault this machine accepted, or listed in `MURK_TRUSTED_SIGNERS`. A machine with neither refuses until the user runs `murk trust`.
- An unsigned vault is refused when the loading key could have signed it, or when `MURK_TRUSTED_SIGNERS` is set. A vault this machine accepted signed that is now unsigned is refused for everyone. The rules for keys that cannot sign follow this list.
- An agent-grant key never counts as a signer, including after it removes its own grant record.
- The vault id must match the pinned one. The save counter must not be below the highest accepted on the checked-out git branch, or the vault is refused as rolled back.
- Two vault files with one vault id are refused (see **Two files with one vault id** below).
- When `MURK_EXPECTED_VAULT` is set, the vault id must equal the one it names and the save counter must not be below its minimum (see **CI and opting out** below).
- A change to a group's membership must be signed by a member of that group. This machine also remembers the members of each group that an accepted vault deleted. Only one of those members can create that group again, while one of them is still a recipient.
- A change to a group's value comes from a vault, or a merge side, signed by a member of that group as this machine records it. Only signed data decides: git history is not read, because nothing signs the commit graph. A merge credits a group membership change only to a side numbered after this machine's last change to that group, and a value change only to a member-signed side that made it.
- For an age signer, the verifying key must be the one this machine pinned for that signer, or the one `MURK_TRUSTED_SIGNERS` gives.
  - A trusted signer with no pinned key yet is refused until `murk trust` confirms the key.
  - A different key for a signer whose key is pinned is refused as a forgery, and `murk trust` will not accept it. An age key's verifying key is derived from its secret, so it cannot change.
  - This also holds for a signer this machine removed: their key stays pinned, so a vault signed as them under another key is refused as a forgery, not as a removed member's vault, and `murk trust --re-add` will not accept it.
  - ssh-ed25519 signers need no pinned key.
- A murk 0.13 (view 1) signature verifies only on a 2.x vault without a vault id or save counter.
  - A view-1-signed vault is refused only where this machine has a 0.14 mark. On a git branch that is a mark above 0 for the branch in the pin. Outside git it is the overall mark or a pinned vault id. A detached HEAD has no mark.
  - Worktrees share the pin, but a 0.14 save gives only its own branch a mark. A load never gives a branch its first mark, and a merge does not either. So a branch that merged the upgrade has no mark until this machine saves there.
  - Anywhere else the vault loads as history. It may narrow the pin and never widen it, and every other rule still applies to it.
  - Once this machine has seen the vault in 0.14 form, that history is read-only: every write over it is refused until `murk trust` accepts that copy.

**Keys that cannot sign.** An `ssh-rsa` or hardware key writes the vault unsigned. A key that cannot sign loads an unsigned vault only when this machine has already accepted the vault: through `murk trust`, `murk init`, its own save or an accepted load. Before that, the vault is refused until `murk trust`. After that, the unsigned vault loads with a warning, and these rules still apply:

- The vault id, rollback, fork and removal checks apply as for a signed vault. But a load of an unsigned vault writes nothing to the trust pin: it does not raise the branch's mark, and it records no removal. So the rollback check compares with the mark of the last `murk trust`, own save or accepted signed load on this machine. After this machine reads an unsigned generation 6, it still accepts an unsigned generation 5 or 4 above that mark.
- An unsigned vault may not widen what this machine encrypts to. It is refused when it lists a recipient, carries an agent grant or changes a group's membership that this machine has not accepted. `murk trust` after review accepts the change.
- A save by such a key refuses to write a vault that lists a recipient this machine has not accepted.
- When a key that can sign runs `murk trust` on an unsigned vault, it signs the vault. A key that cannot sign accepts it without signing it. Teammates whose keys can sign then refuse the vault until one of them reviews it and runs `murk trust`.

Each machine pins its trusted signers' Ed25519 verifying keys.

- A signer-registry entry (recipient → verifying key) is believed only from a vault signed by a signer this machine already trusts, or one the user confirmed with `murk trust`. A pinned key is never replaced.
- A newly authorized age-key teammate's first signed write carries their key in a registry they wrote themselves, so nothing vouches for it. Every other machine refuses that write once and shows the key's fingerprint.
- To accept it, confirm the fingerprint with the teammate out of band (they run `murk trust --print-key`), then run `murk trust`. This is trust on first use.
- After that, any write by a machine that confirmed the key carries it in a registry signed by a trusted signer, and other machines learn it without a prompt.
- ssh-ed25519 teammates, including ones authorized through GitHub, need no confirmation, because the public key is its own verifying key.
- Nothing is pinned from a refused or unverified vault.

**`murk trust`.** This is the explicit trust step. It is needed:

- once per vault on each machine (a fresh clone, a new laptop, the first run after upgrading from 0.13)
- on each machine when a newly authorized age-key teammate first writes
- after a refusal that a human can accept.

It shows:

- the vault id and save counter
- each signer's recipient key and verifying-key fingerprint (`SHA256:` and the unpadded base64 SHA-256 of the verifying key, the `ssh-keygen -l` form)
- the recipient changes since this machine last trusted the vault.

Then it records the decision. On a fresh clone this is trust on first use: murk cannot tell whether the keys shown are your teammates', so compare the fingerprints out of band.

What it does with each kind of vault:

- On an unsigned or stripped vault it re-signs with the user's key, when that key can sign (see **Keys that cannot sign** above).
- A murk 0.13 vault that is read-only here (see the last item under **Trust** above) is accepted without re-signing. `murk trust` says it is read-only until accepted, asks, and records that exact copy for the branch as a SHA-256 fingerprint. The next write upgrades it. On a detached HEAD it refuses, since there is no branch to record the copy on.
- For a murk 0.13 vault, here or when it is refused as pre-0.14 and re-signed, `murk trust` records only that fingerprint. At that moment the trusted set, the groups and the recorded removals stay as they are. So a member who joined after the copy was written is never recorded as removed.
- The save that follows (the re-sign, or the next write after a read-only accept) is an own save, a save this machine makes itself. It changes the trusted set only by what it adds or removes itself, and it pins the groups the file it writes carries, which are the copy's. Narrower groups only make the group rule stricter. It does encrypt to the copy's recipients, so review the copy first. A real removal is still learned only from a vault this machine accepts as current.
- Suppose `murk trust` accepts an older murk 0.13 copy of this vault for another reason, after this machine saw the vault in 0.14 form. (For example, the copy is signed by a key this machine did not trust yet.) The acceptance then adds what the user accepted: the copy's signer and recipients become trusted. It narrows nothing. Members who joined after the copy was written stay trusted, nobody is recorded as removed, and the pinned groups stay.
- Accepting another vault's file is unchanged: it replaces the trust state for that vault, as before. An unsigned or stripped murk 0.13 file of another vault is the exception. Once the pin has a vault id, it is refused as another vault (not as unsigned or stripped). `murk trust` refuses to accept it at all, so it is never re-signed under this vault's id.
- It refuses a vault signed by a grant key, and refuses to run for a grant identity.
- It refuses to run under `MURK_AGENT`, with any flag except `--print-key`, before it asks or writes anything. A person reviews the vault and runs `murk trust` in a shell without `MURK_AGENT`. For a 3.x vault, under `MURK_AGENT`, the refusals for a vault not trusted here yet, an untrusted signer, a rollback, another vault's file and a fork name that step. Some other refusals still name `murk trust` itself, and running it there gives the refusal above. Like every agent-context rule, this holds only while the agent leaves `MURK_AGENT` set.

**CI and opting out.** `MURK_TRUSTED_SIGNERS` names the signers allowed to sign, separated by commas or newlines. For a 3.x vault, an age signer is `age1…:<base64 verifying key>`, and an ssh-ed25519 signer is its public key line. A post-quantum vault takes pair entries, `pq SHA256:<recipient> SHA256:<signer>`. `murk trust --print-key` prints your own entry in the form of the vault. The variable:

- replaces the pin's trusted set
- pins those verifying keys for the load
- never widens what the pin trusts later
- makes an unsigned vault an error for every key.

A bare age key without its verifying key, or any other invalid entry, is an error. A value that is set but names no signer (empty, blank, or only commas and newlines) is an error, because a missing CI secret arrives as an empty value. So is a value that is not valid text. murk never takes either for unset: to rely on the pin alone, unset the variable.

Set `MURK_TRUSTED_SIGNERS` only from a CI secret or the real process environment. Never set it from a file in the repository, or from a `.env` that an app's dotenv loader reads. The CLI never reads `.env`. The Python and Node bindings read the process environment, so an app that calls `load_dotenv()` or `dotenv.config()` before `murk.load()` lets a repository `.env` choose the trust anchor.

A grant's key file carries the same entries as `# murk-trusted-signer:` header lines, written when the grant is minted or renewed. They are the signers the operator's pin trusts (grant keys excluded, and an age signer whose verifying key this machine has not confirmed left out), plus the key that minted the grant.

- When a grant loads the vault, the signer and its verifying key come only from those lines, plus any `MURK_TRUSTED_SIGNERS` entries. Nothing inside the vault, the registry included, is consulted for the signature check. Only after it passes does the grant decrypt its own values.
- A key file with no such lines and no `MURK_TRUSTED_SIGNERS` is refused, with a message to mint the grant again.

`MURK_EXPECTED_VAULT` names the vault a runner may load, as `<vault id>:<minimum generation>`. When it is set, murk refuses a vault whose vault id is different, or whose save counter is below the minimum. The check applies to keyed loads, agent grant loads and each side of a merge, with or without a pin. `murk trust` cannot accept such a refusal: only the variable decides it. A value that does not parse is an error. So is a value with a third part, because this release does not check a revision. A value that is set but empty is an error too, because a missing CI secret expands to an empty string. To turn the check off, unset the variable. `murk verify` prints the value for the vault it checked on standard output: the vault id and the vault's current save counter. Set the variable only from a protected CI variable, as for `MURK_TRUSTED_SIGNERS`.

`MURK_NO_SIGNER_PIN` set to any value (even `0` or an empty string) stops murk creating or writing the pin and its sidecar file. A pin that already exists is still read, and every rule applies against it, so the variable does not switch off the rollback, stripped-signature or removal check on a machine that has a pin. With no pin, or with no home directory, murk does not switch the trust check off. Every signed vault is then refused unless `MURK_TRUSTED_SIGNERS` names its signer, and rollback and stripped-signature detection are off.

**No home directory.** murk takes the home directory from `HOME`, else `USERPROFILE`. An empty or relative value counts as no home directory: murk warns once, and keeps no trust pin and reads no stored key. A relative path would resolve inside the working directory, often a checkout, so a pin that the repository commits there would become this machine's anchor (`docker run -e HOME=` is one way to get an empty `HOME`).

**A pin or key file that a repository tracks.** An absolute `HOME` can also be at or above a checkout (`HOME=/workspace` in a container). murk then asks git, from the pin directory and from each key directory, whether the repository that holds the directory lists a file there in its index. That repository can be the vault's checkout, an outer checkout, the main checkout of a linked worktree or a submodule. When the index lists a file, or git fails, murk warns, uses no trust pin, and stores no key in that directory. The key file that `MURK_KEY_FILE` names is read without this check. The check reads only that one index: it does not see a file that the index no longer lists, or a file copied in from elsewhere. [SPEC](SPEC.md#the-pin) states the limits.

**Where the anchor comes from.** Acceptance comes only from the anchor: the trust pin, `MURK_TRUSTED_SIGNERS` when it is set, or for a grant load the `# murk-trusted-signer:` lines of the grant key file. Nothing in the repository is an anchor. The vault chooses its own recipients and its own signer registry, so a valid signature alone proves nothing.

The anchor must reach murk through a channel that someone with repo write cannot edit: a protected CI variable, or your own shell. A value in a workflow file in the repository, or in `.envrc` (which `murk init` can write), is repository content. So is a `.env` file that a dotenv loader reads. Whoever can push to the repository can change such a value, and then chooses the signers. murk cannot tell where a variable came from, so it cannot check this rule.

**Who writes the pin.** murk writes the pin in four places only: `murk trust`, `murk init`, a load that passed the trust check, and this machine's own save. Each write holds the pin's lock and replaces the file atomically. Next to the pin, murk keeps a sidecar file, `<hash>.lineage.json`, under the same lock. It writes the sidecar first and the pin second. The sidecar holds what murk 0.15.2 and earlier would erase from the pin: removal records, revoked agent grants, deleted groups and the paths of vault files that share a vault id. murk refuses to write a pin through a symlink, but it reads a pin through one. A pin that it cannot read or parse is an error, never an empty pin. These rules protect the pin from other OS users and from repository content. They do not protect it from your own OS user. Any process that runs as you, an agent shell included, can edit the pin file and so choose what this machine trusts. Only OS isolation protects against that (see [Agent feature limits](#agent-feature-limits)).

**Losing the trust files.** The trust pin and its sidecar are part of what this machine trusts. They live in `~/.config/murk/signer-pins/`, outside the repository, and nothing in the vault can rebuild them. When both are lost or deleted, this machine's trust for the vault resets. It no longer remembers whom it removed, which groups were deleted or which agent grants were revoked. It treats the vault as it would on a new machine: a load checked against this machine's pin is refused until `murk trust`, and that step is trust on first use again. Two kinds of load do not need a pin: a load under `MURK_TRUSTED_SIGNERS` (a CI runner, for example) and a grant load, which checks the anchor lines of its key file. A missing pin alone does not stop them, because their signer anchors are unchanged. A grant load reads no pin. A load under `MURK_TRUSTED_SIGNERS` still reads a pin and sidecar that exist: a corrupt pin is still an error, and a removal record that survives can still refuse a signer that the variable names. The value record of group values is written again by the next load of the vault at a mark, and a missing record of when a group last changed reads as the pin's save counter, which only refuses more.

Losing only the sidecar is worse, because nothing reports it. Since murk 0.15.3, the records of deleted groups and of revoked agent grants live only in the sidecar. murk cannot tell a lost sidecar from a pin written before the sidecar existed. So the vault loads as before, and those two protections are gone without a warning. The removal records stay, because the pin file holds them too. Losing only the pin keeps the sidecar's records, but a load checked against the pin is refused until `murk trust`.

What to do:

- Keep `~/.config/murk/signer-pins/` with the rest of your configuration, in the same backup as your key files.
- Restore a pin and its sidecar together, from the same backup. A pin restored without its sidecar has the gap above. An older backup also remembers less than the files you lost.
- After any loss, review the vault with `murk trust`. Check that no one you removed is listed again, that no revoked agent grant is back and that no deleted group has returned.

**Publishing a vault.** A save, a keyed merge and the re-sign of `murk trust` check the vault against the pin and the sidecar before they write it. Another worktree of the same repository shares that pin, and it can record a removal or a revoked grant while the save prepares. So murk keeps a copy of the pin, the sidecar and the vault file from the start of the save. It signs without holding the pin lock. Then it takes the pin lock and reads the three files again:

- When all three are unchanged, it replaces the vault file and, for a save, records the save in the pin.
- When the pin or the sidecar changed, it waits a short random time and starts the save again from the new state. The waits grow from up to 25 ms to up to 400 ms, and add up to at most 4.8 s. After 16 attempts it stops and writes nothing: "nothing was written: the trust state for P changed 16 times while murk was saving, because other murk processes on this machine (for example in other worktrees of this repository) were saving at the same time. Running the command again is safe." This can happen when many worktrees of one repository save at the same time.
- When the vault file changed, for example through git or an editor, it stops at once and writes nothing: "P changed on disk while murk was saving, so murk did not overwrite it. Nothing was written."

A merge publishes its result under the same lock, and writes no pin. The next load records the result. murk always takes the vault lock before the pin lock, and never holds the pin lock while it signs, prompts or runs an editor.

**A read-only pin directory.** To take the pin lock, murk creates the pin directory and opens the lock file next to the pin for writing. When it cannot, because `HOME` or the file system is read-only:

- A load still works. It warns that it cannot write the pin, and this machine does not remember what it accepted.
- A save or keyed merge with no pin and no sidecar for the vault publishes without the pin lock, writes no pin and warns. A runner that loads only with `MURK_TRUSTED_SIGNERS` is usually in this case.
- A save or keyed merge with a pin or sidecar for the vault fails and writes nothing. Without the lock, another process that shares the directory could record a removal or a revoked grant while the save runs. `MURK_NO_SIGNER_PIN` does not help here, because the pin still applies. Run murk with a writable `HOME`.

**Rollback.** The save counter's high-water mark is kept per git branch. A detached HEAD, a branch this machine has never seen and a runner without a pin have no mark. The mark refuses a revision with a lower counter. It does not refuse a genuine revision from a stale fork whose counter is higher (item 10 under **What it does not prevent**). To revert on purpose:

1. Restore the older file.
2. Run `murk trust`. It shows the counter going back.
3. Make any write. That save is numbered above everything this machine accepted, so teammates accept it as newer.

`git revert` of a vault commit and cherry-picks are covered in item 8 under **What it does not prevent**.

**Removal is permanent.** When a machine accepts a vault that removes a trusted signer, its trust pin records:

- the key
- the generation it was removed at
- the branch it was made or accepted on.

A machine records the removal when it accepts the branch's next vault, even when it has saved more often on another branch. It compares that vault with the one it accepted at the branch's previous mark, so a member added only on another, unmerged branch is not taken for removed. The branch the removal is recorded on is the one checked out at that load or save. A load on a branch this machine never accepted, or on a detached HEAD, is history and records no removal. A branch whose mark an older murk set has no previous vault to compare with, so there only a load newer than everything this machine accepted records a removal.

From then on, this machine refuses a vault signed by that key on every branch, on a detached HEAD and outside git. The merge driver judges removals whichever branch it merges into.

The one exception is that key's own vault from before its removal. The refusal skips it only when all of these hold:

- it is checked out on a branch the removal has not reached
- the checkout is at the commit this machine made or accepted the removal at, or an ancestor of it
- the vault file is exactly as committed
- it is numbered at or below the generation the key was removed at.

Above that generation it is refused everywhere, including in the history of a machine that learned of the removal late.

The exception fails closed. There is none:

- when no commit was recorded (outside git, a removal accepted from an uncommitted vault file, or a pin from before this rule)
- when git no longer has the recorded commit.

For this exception murk never infers the commit from branch tips. For a removal this machine makes, the recorded commit is the one checked out when it saves, before the removal is committed. If a removal is abandoned (its branch is never merged), `murk trust --re-add` undoes it on a machine that recorded it.

A vault that passes the exception loads, and it never makes the key trusted again. On a branch this machine never accepted it is read-only: a save that keeps the key is refused.

A vault that lists the key is refused where the removal applies, at any generation:

- on the branch it was made or accepted on
- on any branch where this machine later accepts a vault at or after the removal that no longer lists the key
- on a branch this machine accepted before, whose git history holds the removal. For a removal accepted from another signer, that is the recorded commit: it is the commit checked out or an ancestor of it, and its vault no longer lists the key. For a removal this machine saved itself, the recorded commit still lists the key, so murk uses the tip of a local branch the removal is recorded on instead: the tip is the commit checked out or an ancestor of it, descends from the recorded commit, and its vault no longer lists the key. Failing both, murk reads the branch's own vault history, on every path and not only first parents: a commit that drops the key from one of its parents' vaults, after the last vault this machine's record shows still listing the key (at most 10000 revisions of the vault file). Only the key's presence counts, not other changes in that commit. It reads recipients without checking signatures, which is safe because it only applies to a key this machine already recorded as removed. So a removal merged into main through a pull request applies on main even before this machine loads main, whichever way it merged: fast-forward, merge commit, squash merge or rebase merge, with the topic branch kept, deleted, renamed or moved on, and also when the drop reaches main only through a second parent (a branch merged main with `-s ours` and main fast-forwarded to it). The same holds for a removal saved on a detached HEAD, and for a removal a teammate's machine accepted on its own branch at a merge or squash commit main never holds. Where git cannot decide, murk refuses a vault there that lists the key, says it cannot tell whether the branch merged the removal, and names the way out that fits the cause: past 10000 revisions, fetching cannot help; a shallow clone whose boundary cuts the walk, `git fetch --unshallow`; a partial clone missing vault objects the walk needs, `git fetch --refetch --no-filter <remote>` and unsetting the remote's promisor config; a garbage-collected recorded commit, or a vault revision that is not a vault, does not parse or is over 8 MiB, nothing fetching can fix; a missing object in a full clone, `git fetch --refetch`. A shallow or partial clone that holds everything the walk reads is decided normally, and a commit from before the vault's directory existed reads as having no vault file, not as a missing object. Each refusal that offers `murk trust --re-add` says it trusts the key again on every branch on this machine, including branches that did merge the removal, so it comes after the history fix where one exists
- on a detached HEAD
- outside git
- on any branch this machine never accepted, because that branch may be a replay.

Only this listing rule is relaxed, on two kinds of branch:

- a branch this machine accepted before the removal reached it
- a never-accepted branch checked out at the commit this machine made or accepted the removal at, or an ancestor of it, while the vault file is exactly the one committed at HEAD. Any uncommitted change to it, for example `git checkout <old> -- .murk`, loses the relaxation.

On such a never-accepted branch, a save that would keep the key is still refused. No vault on a relaxed branch drops the recorded removal. This holds in `MURK_TRUSTED_SIGNERS` mode as well.

A vault that lists the key at or below the generation of the removal is refused as rolled back. A vault that lists it at a higher generation is refused too, because murk cannot tell a deliberate re-add from a stale fork that still lists the key. The message says both, and names `murk trust --re-add`.

A removal made on an unmerged feature branch has these effects:

- It refuses the removed person's new signatures on this machine at once, on main too.
- Main's vaults that still list them keep loading until the removal reaches main.
- Until then they are still a recipient on main, so every secret added or rotated there is encrypted to them, and they can read it.

So merge the removal into main before adding or rotating secrets elsewhere. A `--rotate` on the feature branch protects only the values rotated there.

Merging the removal into a branch the removed member wrote to stops with a conflict naming their side. To recover:

1. Keep the side that removed them (`git checkout --theirs -- .murk`) and `git add` it. That drops every vault change made on the other branch since the two branches split, by anyone, not only by the removed member.
2. Run `murk trust`. The kept vault may read as a rollback or fork. Accepting it never trusts the removed member again.
3. Find that branch's last vault commit not signed by them (`git log -- .murk`).
4. List what differs with `murk diff <that commit> --show-values`, and review it change by change. A later vault signed by a trusted member can still carry the removed member's changes.
5. Make again with murk only the changes trusted members made, and commit.

murk 0.14 has no automatic re-merge for this. The refusal first suggests updating to the vault that removed the key (pull, or merge the removal into this branch).

The record belongs to this machine's pin for this vault path. There, it clears only through one of these, run by this release on this machine:

- this machine's own save that adds the key again (`murk circle authorize`)
- `murk trust --re-add` naming the key, after review
- the acceptance of another vault at this path.

No load clears the record, whatever the vault's generation, and no merge does. To re-add a member on purpose, a member runs `murk circle authorize`. Then each teammate machine whose trust pin recorded the removal runs `murk trust --re-add <key>` once, after review. When the vault does not list the key yet, `murk trust --re-add` clears the record and writes nothing, so a teammate can consent before the re-add arrives.

A record does not follow the vault to another path. After a rename, and after `murk trust --shares-identity-with`, the other path has no record (see *Residuals*).

**Older murk components.** murk 0.15.2 and earlier clear the record when they load a newer vault that lists the key. So this release keeps its own copy of each removal record in the sidecar file, which older components do not write. It makes the copy the first time it reads or writes the trust pin after the record was made. A read that finds nothing to copy takes no lock and writes nothing. When the pin file no longer records a removal that the copy holds, murk keeps the key removed and prints: "the trust pin for P no longer records K as removed, but the copy of this release does. An older murk component (0.15.2 or earlier) under this HOME probably accepted a vault that lists them." The message names the components to look for, and tells you to run `murk trust --re-add` again with this release if the re-add was deliberate. A re-add made with an older component must be made again with this release. If the re-add was not deliberate, restore the last good vault file and rotate the values the older component wrote, as [Upgrading from murk 0.15](https://murk.interrupted.sh/guides/upgrading/#when-murk-says-the-pin-no-longer-records-a-removal) describes.

murk makes no copy under `MURK_NO_SIGNER_PIN`. When it cannot write the sidecar, it warns once: "cannot copy the removal records for P into F: E. An older murk component under this HOME can still erase them." The command still runs, and judges by the records in the pin file.

*Residuals:*

- A replay on a branch this machine accepted before the removal is not refused for listing the key. That branch never contained the removal, so its own rollback mark is what protects it. A save there may keep the key. But merging it into a branch with the removal still meets the merge driver's checks: a one-sided removal conflicts, and a merge result that keeps the removed key is a conflict.
- The record is per machine. These have no record, and accept a vault that lists the key again: a fresh clone or a second laptop that never accepted the removal, a runner without a trust pin, a runner that loads only with `MURK_TRUSTED_SIGNERS` (such a load never records a removal, see limit 10), and an agent grant, which reads no trust pin. There, history is covered only by the rule that reading never widens trust, and by review at `murk trust`.
- An older murk component does not check the record. It loads a vault that lists the key, trusts the key again, and its saves and merges encrypt to them. Values it writes that way are readable by the removed member. The removal holds in full on a machine only when every murk component on it is this release or later: each `murk` on `PATH`, the `murk` that git runs as the merge driver, and the Python and Node bindings.
- A removal that an older component records and then erases, before any part of this release reads the trust pin, has no copy (limit 10).
- Where git cannot show whether a branch's history holds the removal (a shallow clone whose boundary cuts the walk, a partial clone missing vault objects the walk needs, a vault revision that does not parse or is over 8 MiB, a git failure, more than 10000 revisions of the vault file), murk refuses a vault there that lists the key, so a branch that never merged the removal but has such a history is refused too, until the missing history is fetched or this machine re-adds the key on purpose. A repo writer who pads the history or commits junk or huge files gets a refusal, never a load.
- When the commit this machine recorded the removal at is gone (the history was rewritten and garbage-collected), murk has no bound for the walk: a vault that lists the key is refused on every marked branch the removal is not recorded on by name, until this machine re-adds the key on purpose. Fetching cannot help.
- Another machine's drop and re-add of the key on a branch, after the commit this machine's own removal is recorded at (for example on main, while this machine removed the key on an unmerged release branch), reads as the removal reaching that branch. The key stays removed on this machine (decision 10): the branch's vault is refused until this machine re-adds the key on purpose with `murk trust --re-add` or `murk circle authorize`, and the refusal names that way out.
- The history walk follows one path of the vault file. A drop made while the file had another name (before a `git mv` to the current name) is not seen, and after a rename the new path starts with its own pin and no removal records (see the next item).
- Records belong to one vault path (3.x vaults; a post-quantum vault keeps one trust file per vault id, limit 11 of Post-quantum vaults). After `git mv .murk secrets.murk`, `murk trust --vault secrets.murk` starts a pin with no removal records. `murk trust --shares-identity-with OTHER` deletes the pin and sidecar of OTHER, their removal records included, and does not warn that the records are gone. On a case-insensitive file system, `.MURK` and `.murk` are one file but two pin paths: murk refuses `--vault .MURK` as a second file with the vault id, and its hint, `--shares-identity-with .murk`, deletes the records kept for `.murk`. In each case a stale fork that lists the removed member loads at the other path.
- A load of an unsigned vault (by a key that cannot sign) records no removal.

**Revoked agent grants stay revoked.** Once a key is an agent grant in a vault and its grant record leaves, a machine on this release that knows of the revocation never writes or accepts as current a vault that lets the key read again. The record leaves through `murk agent revoke`, the pruning of an expired grant, `murk agent grant --renew` (for the old key), or a merge that drops it. This holds whatever the grant's key file says, and with `MURK_KEY`. The residuals below say where it does not hold.

- **The record of a revocation.** When a save or a keyed merge drops a grant record, it writes a revocation id for the key: 16 random bytes as hex. The ids go into `revoked_grants` in the encrypted meta. The vault signature covers that field, and the MAC does not. Each machine that accepts the vault as current, or saves it, also keeps the ids in its sidecar file.
- **A grant that leaves without a record.** Suppose this machine saw the grant live on the branch checked out, at a commit related by ancestry to the commit checked out now. A save on that branch that holds no grant record and no id for the key writes a new id. This covers a revocation made by an older murk component, which writes no ids.
- **Refusals.** A vault that lists the key as a recipient without a grant record is refused on every load. A vault that holds a grant record or an `agents` entry for the key is refused on a current load, by `murk trust`, by every save and by a keyed merge result. `murk circle authorize` refuses the key. Only `murk trust --re-add` lifts these refusals (see **Recovery**).
- **History.** An older revision that still holds the grant, read on a detached HEAD or on a branch this machine has not accepted, loads with a warning. murk says that a save, a merge or `murk trust` that keeps the grant is refused. Such a load records no revocation id and no sighting. So `git bisect`, tags and release branches from before the revocation stay readable.
- **Recovery.** `murk trust --re-add <key>` shows the key, the signer of the vault, and each revocation id this machine holds for the key, with where the id came from. After confirmation, it re-admits exactly those ids. A later revocation of the same key gets a new id, which still counts. When the vault lists the key and its own set holds an id for it, `--re-add` signs the vault again without those ids. A key that cannot sign is refused there.

*Residuals:*

1. A trusted signer who writes with a modified murk that drops the set, read by a machine that never saw the set: a fresh clone, or a runner without a trust pin.
2. A machine that never saw the grant live on that branch, nor a vault set that holds it, has nothing for that key. A grant revoked before any machine ran this release on that branch is in no set.
3. A save by murk 0.15.2 or earlier drops the set from the vault. Machines on this release still refuse the grant through their sidecar, and they write the set again on their next save. A runner without a trust pin reads such a vault without the check.
4. A grant load cannot read the meta and reads no trust pin, so it never sees the set. When a modified murk or an older component publishes a vault with an `agents` entry for a revoked key, the holder of that key can read with it.
5. An older murk component on the same machine does not check the set. It reads a vault that lists a revoked grant key.
6. Sightings follow branch names and commits. After `git branch -m`, the sightings stay under the old name. After a rebase, an amend or a squash, the sighting commit is gone. In both cases an older component's revocation on that branch gets no id from this machine. A branch name reused for a new branch cut at an ancestor of the sighting gets an id at its first save, which revokes a grant that is still live on the old branch. `murk trust --re-add` after review clears it.
7. Nothing prunes the record. Each revoked grant, expired grant and `--renew` adds an id that every later revision of the vault, and the sidecar, carries. Routine grant churn (short-lived CI grants, `--renew`) therefore makes the vault grow without bound. Only `murk trust --re-add` takes ids out.

**Registry entries depend on whoever added them.** A verifying key pinned for a teammate from another signer's registry counts only while that signer is trusted. Removing the signer drops it, so a key the signer bound to a teammate's name stops working.

**Registry entries follow group membership and their adder's standing.** An entry held on a signer's word counts only while that signer is trusted, has a key that counts by the same rule, and is a member of every group its recipient is in, including a group that was deleted while the recipient was in it. The rule is worked out from the confirmed keys outward, so a chain of vouches counts only back to a confirmed key. When an accepted vault breaks it (the recipient joins a group the signer is not in, the signer leaves one, or the signer or the entry the signer's word rests on goes), the entry is dropped and stays dropped, even if the signer is re-added or joins the group later. So a trusted signer who bound a key to a teammate's name cannot use it to change a group they are not in, to re-create a deleted group, or after they are removed, directly or through an entry they vouched for under that name. A merge, `murk diff` and a grant minted here use the same rule. The teammate's next signed write needs `murk trust` after a fingerprint check, unless a later vault carries their key, signed by someone who may vouch for them (in practice a group member who confirmed it). The vault that drops the entry does not count for this, even when its signer may vouch. While a deleted group's record exists, a former member whose key is held on a non-member's word stays refused until `murk trust`: rule 7 lets a vault signed as a former member re-create the group, so the non-member could otherwise re-create it under that name. A grant key file minted before a drop keeps its anchor lines until the grant is renewed.

An entry counts as independently confirmed only when it is one of these:

- the signing key of a vault the user accepted with `murk trust` after seeing its fingerprint
- the machine's own key.

`murk trust` shows every recipient's fingerprint, but it confirms only the signer's. The other entries in that vault stay held on the signer's word.

Two things do not confirm an entry:

- A vault signed with the entry while the adder was trusted does not confirm it (the adder chose that key and may hold it).
- Another signer's registry carrying the same entry does not confirm it either (their machine may have pinned it on the adder's word).

A save never writes a registry entry that its machine holds on another signer's word. It writes only keys that machine confirmed itself, plus the writer's own. So once the adder is removed, the entries they added stop counting on every 0.14 machine, not only on the machine that saw them added.

*Residual:* pins written before 0.14 have no adder record, so their entries count as confirmed, and a machine still on such a pin can keep vouching for them.

**Reading a branch never widens trust unless this machine accepted that branch before.** A load is *current*, and may add trusted signers, verifying keys or group members, only when both of these hold:

- it is newer than everything this machine accepted
- it is outside git or on a branch with a mark from an earlier `murk trust`, an own save or a current load.

A murk 0.13 vault has no counter, so a load of one counts as newer only while the pin holds no 0.14 state (no mark and no vault id). After that, a 0.13 vault that still loads, on a branch with no 0.14 mark, is history, and read-only until `murk trust` accepts that copy.

Any other load is *history* and only narrows the pin:

- a branch this machine never accepted (such as an unmerged pull request, even with the highest counter)
- a detached HEAD
- a branch behind the mark
- a vault with a counter already accepted
- `murk diff`.

Reviewing a pull request from a trusted signer therefore never trusts the people it adds. This matters because branch protection may stop that signer from making the same change on main. A teammate added on such a branch signs there only after the change reaches a branch this machine accepted, or after `murk trust`.

**Counter bounds.**

- A vault more than 1,000,000 generations above the machine's mark is refused until `murk trust`. A machine whose mark is still 0 has no such limit.
- A generation above 2^53 - 1 is refused everywhere, and `murk trust` will not accept it, so no signer can push the counter to where it stops increasing.
- A save or keyed merge never writes such a vault. One that would number it above 2^53 - 1 is refused and writes nothing (a merge stops as a conflict and leaves ours as the working file). A merge without a key never raises the counter itself: it keeps ours'.

To write again, restore an earlier vault (from git, or an earlier copy outside git) and run `murk trust`.

- Outside git that is enough.
- In a git checkout, `murk trust` lowers only the branch's mark, and a save is numbered from the machine's overall mark. So on a machine that accepted a vault at the cap every save stays refused. Only deleting that machine's trust pin (the refusal names the file), then trusting the restored vault again, recovers it.

*Residual:* a trusted signer can still raise the counter by up to 1,000,000 per accepted vault.

A different vault with the generation already accepted on the same branch is a fork, and is refused until `murk trust`. The same counter on two branches is normal, and the merge driver merges it.

**Writing into a vault you are not on.** An outsider with repo write access can replace `.murk` with an empty vault (no secrets, no meta) that lists only their own key. murk refuses to load such a vault for any key the header does not list ("not a recipient"). `save` also refuses whenever the saving key is not a header recipient. So a victim's `add` or `import` cannot encrypt secrets to recipients the attacker chose. As a side effect, you cannot remove your own key from a vault and still be the one who saves it.

**Two files with one vault id.** A byte copy of a vault file keeps its vault id, so the id check cannot tell the copy from the vault. murk therefore refuses a vault when another vault file in the same git checkout carries its vault id:

- Another git-tracked vault file (`.murk`, `.murk.*` or `*.murk`) with the same id. When this machine's pin already records the id at this path, murk loads the vault and warns about the other file. Otherwise it refuses.
- A path that this machine pinned for the same id in the same repository, while that path is still a tracked vault file. An untracked copy, for example after `git mv`, does not count.
- A path that `murk trust --shares-identity-with` retired.

To choose one file, review both, then run `murk trust --vault <path> --shares-identity-with <other path>`. This machine then trusts the vault at `<path>` only, and refuses the other path from then on. When the other path has its own pin for that vault id, murk deletes that pin and its sidecar, with any removal records they hold. It does not warn that those records are gone, and it does not delete the other file. `murk verify` and `murk doctor` report each such file. Outside git, and for a vault with no id, these rules do not apply. Making a new vault id for a copy is not in this release.

murk finds the other files by name only: git-tracked files named `.murk`, `.murk.*` or `*.murk`. A vault file with another name (for example `prod.vault`) and a byte copy of it (`staging.vault`) both load, each with its own pin, and murk does not warn. Give every vault file a name of that form.

**History that git reports.** murk asks git which vault a commit holds and whether one commit is an ancestor of another. It runs git with replace refs and grafts turned off (`GIT_NO_REPLACE_OBJECTS=1`, `GIT_GRAFT_FILE=/dev/null`), so a replace ref or a graft that someone added cannot change those answers. A commit that git no longer has counts as not an ancestor.

**What this prevents.**

- An outsider replacing `.murk` with a vault encrypted to the victims' public keys. Unsigned, it is refused. Signed by the outsider's own key listed as a recipient (self-enrollment), it is refused as an untrusted signer. That holds on a machine that has the vault pinned, and on a fresh clone until a human runs `murk trust` and accepts the key shown.
- An agent grant forging a vault with its own key, with or without its grant record.
- Replaying an older signed revision (reverting rotated values) onto a branch this machine has seen, when its counter is at or below this machine's mark for that branch, and copying another vault's file over this one. A genuine revision from a stale fork, whose counter is above the mark, is not refused (item 10 under **What it does not prevent**). A revision that lists a member this machine recorded as removed is refused at any counter where the removal applies (see **Removal is permanent** above). The exception for another vault's file is two vaults copied from one murk 0.13 vault:
  - They share a vault id derived from its creation time and name, so the id check cannot tell them apart.
  - A load then refuses the other vault's file only through the counter (rolled back or forked), when its generation is at or below this machine's mark. It accepts the file when the generation is higher.
  - The merge driver accepts the other vault's content whenever a signer this vault trusts signed it.
  - A murk 0.13 file has no id of its own and is compared by that derived id, so another vault's 0.13 file is refused on every branch. That holds for an unsigned or stripped 0.13 file too once the pin has a vault id. It is refused as another vault (not as unsigned or stripped). `murk trust` refuses to accept it at all, so it is never re-signed under this vault's id.
  - The creation time and name are covered by neither the 0.13 signature nor the MAC, though. A member of another vault, or two vaults created in the same second under the same name, can make that vault's 0.13 file derive this vault's id. An example is another vault's 0.13 file, signed by a trusted member, whose header someone with repo write edited to match.
  - On a branch with no 0.14 mark such a file loads as history, and its values are READ as this vault's. That read-side limit remains.
  - A write over it is refused until `murk trust` accepts that copy, so a save never gives this vault's id to the other vault's contents and recipients unless the user accepted that file. `murk trust` records only that copy's fingerprint and does not trust its recipients. The next save does encrypt to them, so review the file first.
- Laundering through the merge driver: a side that fails these checks is a conflict, and the driver never re-MACs or signs it.
- Registry poisoning: a registry entry in a vault that no trusted signer signed is ignored. A second spelling of a recipient key surviving `circle revoke` is also prevented.

**What it does not prevent.**

1. A **trusted signer** (a current non-grant recipient) changing values, adding recipients or granting agents. That is authorized by design. Signatures make it attributable, like signed git commits. The malicious-recipient boundary is unchanged.
2. A **compromised trusted key**. Whoever holds it is a trusted signer.
3. The **first trust decision** on a machine (`murk trust` on a fresh clone, after upgrading from 0.13, on a newly authorized age-key teammate's first write, or a CI runner's `MURK_TRUSTED_SIGNERS`). murk shows each signer's recipient key and verifying-key fingerprint. Checking them out of band is the user's job. Signed git commits help here.
4. **Rollback where no mark exists**: this covers
   - a branch this machine never recorded (for example a PR branch checked out for review)
   - a detached HEAD
   - a branch with no 0.14 mark, where an older 0.13 revision loads as history (read-only once this machine has seen the vault in 0.14 form)
   - a runner without a pin. With `MURK_EXPECTED_VAULT=<vault id>:<minimum generation>`, set from a protected CI variable, the runner refuses another vault and any revision below the minimum.

   A load by an agent grant reads and writes no trust pin. Only `MURK_EXPECTED_VAULT` gives it a rollback check.

   A branch gets its first mark only when this machine saves there. A load does not give one, and merging the upgrade does not either. So a branch that merged the upgrade stays in this group until this machine saves there.
5. A team **entirely on keys that cannot sign** gets no signatures, and integrity rests on signed git commits. In a mixed team, such a key's write is refused on teammates' machines until a signing teammate reviews it and runs `murk trust`, which re-signs it. A signed git commit anchors integrity only if its key is a trusted signer of the vault: an ssh-ed25519 key in the set this machine trusts (the local trust pin, or `MURK_TRUSTED_SIGNERS`). A signature by any other key, including one git itself accepts, proves nothing about who landed the commit. `murk verify` checks the last commit touching the vault against that set and reports a signature by any other key as a finding, not as signed.
6. **Header-only commands** (`ls`, `info`, `circle`, `skeleton`, `agent plan`, `policy show` and the rotation check in `doctor`) read the plaintext header without checking the signature, with or without a key. `rotate --list` does the same only when no key resolves. With a key it checks the MAC, signature and trust first.
7. `MURK_NO_SIGNER_PIN` stops pin writes, and no home directory (an unset, empty or relative `HOME`) turns off the pin, as described above. A machine with no pin has no rollback mark.
8. **Cherry-picking and reverting vault commits.** A cherry-pick of a vault commit runs the merge driver with the commit's parent as the common ancestor.
   - When that parent is genuine and signed by a current trusted signer, the change applies as it does in git. The machine that runs the cherry-pick signs the result. This includes a commit whose change this branch already contains or later undid: the change comes back (limit 11).
   - When the common ancestor is unsigned, forged, unreadable, or signed by a key outside the current trusted set, the cherry-pick or merge conflicts on every difference and keeps this branch's values.
   - When the commit's vault file is older than its parent's (a revert commit, or a restored file), murk refuses it as rolled back and leaves this branch's vault file as it was.

   `git revert` of a vault commit that a later vault commit follows stops with a conflict, and leaves the vault file as it was. Reverting the newest vault commit needs no merge: git writes the older file, and murk refuses it as rolled back until `murk trust`. Before you push a cherry-pick, review its vault change with `murk diff`.
9. A vault last written by murk 0.13 or earlier keeps its v1 signature until its next save. Until then, its vault name, repo URL and creation time can be rewritten undetected on a branch where this machine has not seen it in 0.14 form.
10. **Stale-fork replay.** murk compares a vault with the revision this machine last accepted on the branch by its save counter, not by its history. So a genuine revision from a branch that split off earlier loads when a current trusted signer signed it and its counter is above this machine's mark. That happens when the other branch saved more times since the split than this branch did. Anyone with repo write can commit such a revision onto any branch, the default branch included. It brings back values this branch rotated after the split, policy changes, and signers and recipients added only on that branch. A copy of this vault made outside this checkout, which then saved on its own, loads the same way. A keyed merge can take the older values too (limit 11).

    Such a revision does not bring back a member that this machine recorded as removed, where that removal applies. The removal applies:
    - on the branch where this machine made or accepted it;
    - on a branch where this machine has since accepted a vault without the member;
    - on a branch this machine accepted before, whose git history holds the removal, however it merged there (fast-forward, merge commit, squash or rebase merge; the topic branch kept, deleted, renamed or moved on; the drop arriving only through a second parent; a removal saved on a detached HEAD; a removal a teammate's machine accepted on its own branch). So a removal merged into main through a pull request applies on main before this machine loads main's merge. Where git cannot show whether the history holds it (a shallow clone whose boundary cuts the walk, a partial clone missing vault objects, a vault revision that does not parse or is over 8 MiB, a gone recorded commit, a git failure, more than 10000 revisions), it applies too: murk refuses, says it cannot tell and names the way out that fits the cause;
    - on a branch this machine has no mark for, on a detached HEAD, and outside git.

    There, murk refuses a vault that lists or is signed by that member, at any counter, until someone runs `murk trust --re-add <key>` on this machine. On a branch that this machine accepted before the removal reached it, a vault may still list the member: that is the branch's own history.

    A machine with the record still loads such a revision on a branch it accepted before that never merged the removal, where git shows the whole history back to the record.

    It also loads such a revision at another path of the vault, because the record belongs to one vault path: after the vault file is renamed, after `murk trust --shares-identity-with` deleted the other path's pin and sidecar, or under another spelling of the path on a case-insensitive file system.

    To re-add a member on purpose, a member runs `murk circle authorize`. Then each teammate machine whose trust pin recorded the removal runs `murk trust --re-add <key>` once, after review.

    These have no record to compare with, and load such a revision:
    - a fresh clone or a second laptop that never accepted the removal
    - a runner without a trust pin
    - a runner that loads only with `MURK_TRUSTED_SIGNERS`, because such a load never records a removal. This is deliberate. Such a runner trusts only the signers in that variable, so it already refuses a vault that a removed member signed. What it does not get is the refusal of a vault that only lists the member, and that refusal protects the vaults it saves. If such loads recorded removals, any signer named in the variable could lock a member out on that runner. A CI job that saves to the vault should keep a trust pin and load without the variable, or rely on the minimum in `MURK_EXPECTED_VAULT`.
    - an agent grant, which reads no trust pin
    - the merge driver when git runs it under another `HOME`, for example from a sandboxed GUI client or IDE. With no trust pin there, the merge stops with a conflict and nothing is signed. With another trust pin there, the merge is judged by that pin, which has none of this machine's removals.
    - **an older murk component (0.15.2 or earlier) under the same `HOME`**: a `murk` earlier on `PATH`, the merge driver that git runs (`murk merge-driver`, found through git's own `PATH`, which a GUI client or an IDE can set differently), and the Python and Node bindings.

    An older component does not check the removal. It loads the revision, trusts the member again, and its later saves and merges encrypt to them. This release keeps its own copy of the removal where older components do not write. It makes that copy the first time it reads or writes this machine's trust pin after the removal was recorded. From then on, it still refuses such a vault after an older component has accepted one, and it says that an older component is the likely cause. But the values that the older component wrote are already readable by the member. The removal holds in full on a machine only once every murk component on it is this release or later.

    One case is not covered even for this release: a removal that an older component recorded, and that an older component then erased, before any part of this release read the trust pin. This includes every removal recorded before the upgrade and erased before this release first ran. After you upgrade, run `murk verify` once in each checkout before any older component runs again. This release also makes no copy when `MURK_NO_SIGNER_PIN` is set or when it cannot write next to the trust pin. In the second case it says so.

    These things narrow the gap:
    - a revision at or below the mark is refused as rolled back, and a different revision at the mark is refused as forked;
    - on CI, raise the minimum generation in `MURK_EXPECTED_VAULT` after each rotation or revocation;
    - upgrade every murk component on each machine together, and then run `murk verify` in each checkout;
    - run vault merges where git uses your own `HOME`;
    - protect branches, require signed commits, and review every vault change in a pull request with `murk diff`.
11. **A merge can bring back a change this branch undid.** For example, one commit adds a value and a later commit on this branch deletes it. A branch whose tip is the first commit's vault file, made on that commit's parent, merges back cleanly, and the value returns. Every file in this merge is genuine and signed, and git's merge base is real, so murk cannot tell it from new work. The machine that runs the merge signs the result. The same holds for a cherry-pick of a vault commit that this branch already contains (limit 8), for a genuine revision from a stale fork merged as theirs (limit 10), and for schema entries, policy and other changes.

    Two kinds of change do not come back on a machine that knows about them and runs only this release or later:
    - a removed recipient, on a machine that recorded the removal;
    - a revoked or expired agent grant, on a machine that saw the revocation, or saw the grant live on that branch, on history related to the merge, before it was revoked. A rename, a rebase or a reused branch name can hide such a sighting (see **Revoked agent grants stay revoked** above).

    A machine that knows about neither (a fresh clone, a second laptop, a runner without a trust pin) can bring them back. So can an older murk component (0.15.2 or earlier): it checks neither, and it drops the vault's record of revoked grants when it saves. Before you push a merge, review its vault change with `murk diff`.

12. **Group values: what the rule does not prevent.**
    - **A non-member's save on top of a member's change.** A member's machine that has not yet accepted a member's change to a group value refuses a vault a non-member signed on top of it (also a non-member's squash, rebase or merge of such a change). This includes the member's own personal values: a save on their second machine, then a non-member's save on top. The refusal names every changed key, never a value. Recovery: a member reviews it with `murk diff` and runs `murk trust --vault V`, which signs the vault, so the value is carried by a member's signature to every member's machine. This happens once per such change on each such machine.
    - **Whole stale member-signed vaults.** A member's signature vouches for every value of the vault it signs. A stale vault a member signed, numbered above the mark, brings back its old values and memberships on load (item 10). For example, a force-push of a branch to a member's fork tip saved after a change restores a removed member on load. A keyed merge does not carry one further than that: whoever writes the commits chooses the common ancestor, so a merge result never puts a member back into a group this machine accepted them leaving (where ours has them out), and never holds a value that this machine's record for the branch, or its overall record, replaced (unless ours holds it), whatever the sides' signatures. On a fresh branch or a detached HEAD, a slot equal to ours counts as unchanged, so a re-committed vault checked out as ours is accepted there; a plain load or save of that checkout already accepts the same vault, so this adds no new exposure. A stale vault that takes out a member who joined since is not covered: a merge of it is judged by the side rule and the `groups_changed_at` bound only, as before. It denies that member later values and reveals nothing; it can also leave a group with no member who is a recipient, after which anyone may remove that group's values (availability only).
    - **Records hold only what this machine accepted.** A fresh clone, a machine that upgraded after a rotation, or a pin recreated after loss has no replaced value for the rotations before it, so there a stale member-signed vault that holds such a value merges, and a branch with no value record of its own does not refuse one. For membership, a fresh pin still has the per-group bound (`groups_changed_at`, read as the mark), which a stale vault is below. A machine keeps at most 256 replaced values per slot; a slot rotated more often than that (an automated daily rotation passes 256 in about eight months) is judged as any other change again for its oldest values.
      - What still holds on a pin from before this release: for membership, a stale vault numbered at or below this machine's mark at the upgrade is refused by that mark (a missing `groups_changed_at` reads as it). What does not: a save made after the upgrade on a fork that predates a removal made before it, and any fresh pin. For values there are no replaced digests from before the upgrade; a replay then needs a member-signed vault that holds the old value and is numbered above the rotation, that is, a member's save on a branch that predates the rotation (a plain old commit of main is below it, and the merge driver refuses it as rolled back). The release note states both.
      - A route into this residual: a member's review save on a branch that carries a stale membership (a pull request built on an older vault, say), then a fast-forward onto main. On a machine that holds the removal record, the next save there is refused, any save on any branch that writes a value of the group while the vault lists them is refused, and so is a write into the group by the member it lists; to keep them out, run `murk group rm G --member M`. A machine without the record (a fresh clone, a pin from before this release) accepts the vault and its next save can encrypt to them. Because the write check compares ciphertexts, it also refuses an honest `murk circle revoke` or `murk circle authorize` on a branch cut before the member left the group, though the re-encryption keeps every value and discloses nothing new; make that change on the branch that removed them, or merge it in first. murk adds no load check for this: a load writes nothing, and the writes are refused on a machine with the record; on one without it there is nothing to compare. Only machines that hold the removal record are protected.
    - **Authority is not time-indexed.** A revision a trusted signer wrote while not in a group counts as a member's once that signer has joined it.
    - **A member's `murk trust` of a non-member's value.** That member's later saves carry the value under their signature, so other members' machines accept it: the member accepted it on purpose.
    - **A member's own save that changes a group on a stale branch** pins that group's membership as the branch has it, plus the change. It is the member's own decision; review the branch before changing a group on it.
    - **A pinless keyed merge or save.** A runner without a pin judges neither group rule, and still signs what it carried, so its signature vouches for it on every other machine. A runner without a pin trusts every named signer for every group's membership and values. Name only signers you trust for every group the runner reads. This includes the runner's own personal values of keys that a group holds.
    - **The pin is per `HOME` and vault path, not per key.** A value record taken under a key outside a group took that group's values without judging them, and a later load with a key in the group inherits it.
    - **Transition.** The rule is complete only once every member of a group runs this release. A member on 0.15.5 or earlier, a skipped first load, a first `murk trust` and a pinless save or merge each turn a changed value into one a member signed. Values changed before the upgrade become the record when it is first written; review group values once with `murk diff`.
    - **Other lockouts that `murk trust` recovers.** A merge of two branches that both only carry a member's change from their common ancestor (load the branch that holds it first, or `murk trust` there); a merge of a member's deliberate re-add of someone this machine accepted leaving a group, before this machine has loaded it (load that branch first, or `murk trust` there); a member's change to a group on a long-lived branch numbered at or below this machine's last change to that group; and a keyed merge with no value record where ours is not the vault at the mark (run a murk command on the branch first).
    - **Unsigned vaults** get no group value integrity.
    - **Flat trust.** Any recipient can revoke every member of a group, and then remove that group's values.

**Reserved environment names.** A vault writer could otherwise pick `PATH`, `LD_PRELOAD`, `GIT_SSH_COMMAND`, `PROMPT_COMMAND` or `MURK_STRICT` for everyone who runs `eval "$(murk export)"` or `murk exec`. That would mean code execution on teammates' machines, or murk's own hardening switched off. `export`, `exec` and `agent exec` refuse such names unless `--allow-reserved` is passed, and the MCP `murk_exec` tool always refuses them (the list is in [Variable names a vault may not set](https://murk.interrupted.sh/concepts/env-vars/#variable-names-a-vault-may-not-set)). This is a guardrail for a trusted vault, not a substitute for the trust check.

## Post-quantum vaults

> **Draft.** murk writes post-quantum vaults only in part so far (`murk init --pq` and the value commands; see the draft note in SPEC.md). SPEC.md "Post-quantum vaults (format 4.0)" has the rules. This section states what they must give and what they do not.

**What a post-quantum vault must protect.**

- **Recorded copies.** Every age file in the vault is a hybrid post-quantum file (stanza `mlkem768x25519`: ML-KEM-768 and X25519, secure while either holds). Each `shared` and group value is sealed with XChaCha20-Poly1305 under a 256-bit audience key, and each private value and grant copy is such an age file to its one reader. So a copy recorded today stays closed to a future quantum computer, as long as no member's seed is exposed.
- **Writers outside the audience.** An operator who updates a grant's copy of a value uses the grant's public key alone and can read nothing written to the grant. As in 3.0, a grant holds shared values only. Only a member of an audience makes or holds its key, and whoever makes a new key is in the audience that results, so a member cannot remove themselves from a group. A machine with trust records refuses a new key made outside its audience, and `murk trust` lists every new key with its maker: it takes one made by a non-member, or by a maker its records cannot judge, only from a person at a terminal, never under `--yes`, in agent context or under `MURK_STRICT`. This holds also for a vault with a new vault id at a path where this machine knew another post-quantum vault (that vault's records judge the new one as a vault of their own id, and its groups carry over to the new id's records once it is accepted) and in the recovery of lost records. Accepting such a key at a terminal also accepts the vault's groups: when the vault lists the maker in the group, the review says that accepting makes them a member. Only a first trust on a machine with no records for the vault or its path has nothing to judge a maker by, and takes the vault's keys as it takes the rest of the vault.
- **Forged signatures.** Members sign with ML-DSA-44, so a future quantum computer cannot forge a vault signature either.
- **Audiences.** Every value keeps its 3.0 audience. A key for one audience opens nothing in another, and a sealed value moved to another name, audience, epoch or vault fails to decrypt.
- **Removal.** No save made from a state that has seen a member's removal from an audience writes anything they can open, and no merged current vault holds a ciphertext under a key they held after the removal. A member added to an audience gets no key that opens the older versions of its values in git history.
- **Signer registry.** A signing key counts only through the recipient its registry entry pairs it with, and a machine believes an entry under the 3.0 rules: from a trusted signer, only from a member of every group of the entry's recipient (judged again when the recipient joins a group), on that signer's word only while that signer may vouch for the recipient under the 3.0 vouching rule, and never replacing a pinned pair. A save and a keyed merge publish only entries their machine confirmed itself, so a merge never republishes an entry it holds on someone else's word. An entry a machine does not believe never refuses a vault signed by someone else, except by the structural checks: one signing key never pairs with two recipients in a vault, and never with a recipient other than the one this machine pinned it to.
- **Always signed.** An unsigned or stripped post-quantum vault is refused, and `murk trust` never re-signs one, so a repo writer without a member key cannot change the header and have it accepted.
- **Values only their writers change** (SPEC.md, Post-quantum vaults, V2 to V7 and the group bound). A member's private value carries a tag that only the member's key makes, so the member's machine refuses one that another member wrote, though it was encrypted with the member's public key, and it accepts a changed one only from a vault the member signed. A group's value changes on a member's machine only in a vault that a member of the group signed, on every branch, at a detached HEAD and outside git. Each member's machine records, at each branch's mark, the digests of the values it accepted and of those they replaced or removed, so on that branch a replaced or removed value never loads or merges again, whoever signed the vault that puts it back; a keyed merge judges each value by the blob it came from, before any re-seal. A value that is only absent from, or different on, the branch now checked out is not counted as replaced: only a branch's own line, or the vault's line outside git, replaces a value. A value one branch's line replaced stays replaced for every keyed merge on the machine, whichever branch is loaded later and after that branch's records are forgotten, until that branch accepts it again with `murk trust`. A keyed merge credits a group change only from an input numbered after the merging machine's last change to that group, or from the exact revision whose acceptance recorded that change, matched by its fork fingerprint (a hash of its signed body), whose signer must still be a member of the group; and never from one that carries an epoch of the group that machine saw replaced. A vault of another id at a path this machine pinned loads only after a review at a terminal, and no value record carries across ids.
- **Own removals survive interruption.** A removal made by this machine's own save is recorded before the vault file is replaced, as a pending record that every later read counts as a removal, in any worktree and even where it cannot write, until the next write records it as committed. So a save that stops part way never leaves this machine accepting a stale revision that lists the removed member on that branch. murk never decides from the vault file's bytes that the save did not happen, so restoring the old file does not undo the removal. The guarantee is bought by refusal: a post-quantum revoke is refused, before anything is written, on a machine that cannot record the removal (a read-only or missing home directory, `MURK_NO_SIGNER_PIN`). So a CI runner that trusts only through `MURK_TRUSTED_SIGNERS` cannot offboard a member; do it from a member's own machine.
- **No downgrade.** A post-quantum vault refuses legacy, SSH, `github:` and plugin recipients, and a machine that accepted it refuses a 3.x file with the same vault id. A machine that accepted a 3.x vault refuses a 4.0 file with its id, except a move with `murk circle migrate` that it judges against its 3.x records (below). The refusal rests on this machine's trust file for the vault id (`pq-<vault id>.json`), its loss witness and the marker murk leaves in the trust pin. When the trust file is lost while the witness remains, murk refuses the vault at every place until `murk trust`, and while a pin's marker remains, at that place; it never loads it as 3.x. A damaged file for a vault id never refuses a 3.x vault.
- **A member with no registry entry.** A post-quantum vault may list a member whose registry entry the revision does not carry, for example a key a trusted writer added without a bundle. That member reads the `shared` audience from that save on, as any listed recipient does, but cannot sign a vault that loads until a vouched entry for them reaches this machine or `murk trust` confirms their pair.
- **Moving a 3.x vault keeps its records** (SPEC.md, Moving a 3.x vault to 4.0). `murk circle migrate` moves a 3.x vault to post-quantum keys with the same vault id. Each member's new key counts on a machine only through a statement that both their legacy key, as this machine's 3.x records hold it, and the new key signed, and it gets exactly the standing its legacy key had there, never more. A removed member cannot hand over. The switch changes no recipient, group membership or value against a 3.x revision that this machine judges by its 3.x rules, and the 4.0 vault it writes holds no legacy ciphertext. A machine refuses a post-quantum vault of another vault id at a path where it knew a 3.x vault, until a person reviews it with `murk trust` at a terminal.
- **Reviews read the terminal** (SPEC.md, Terminals). Every review question (a pair comparison, the place decision, the review of `murk init --pq --from-copy`) reads its answer from the controlling terminal (`/dev/tty`, or the Windows console), never from stdin, so piped or redirected input cannot answer it. Where there is no terminal the question is not asked: the command refuses, or leaves the pair unverified. That is the case with no terminal, in agent context and under `MURK_STRICT`. On Windows murk counts a console as a terminal only when it is hosted through a pseudoconsole, or when it is a classic console window that is shown (`IsWindowVisible`), in a session other than session 0, in the visible window station `WinSta0`. So a hidden console buffer (a CI job's steps), a classic window that is not shown, and a classic window in session 0 or another window station refuse.

**What it does not protect.**

1. **The history of legacy vaults.** Values that were ever in a 3.0 vault stay exposed in its history, also after the vault moves to post-quantum keys with `murk circle migrate`. An attacker who records the repository now can read every value of every 3.x revision once they have a quantum computer, in every clone, fork, mirror and backup. The move marks every value it carries as owing a rotation at its source, and only that rotation closes the exposure.
2. **Stanza classification is not proof.** murk classifies each stored age file by its stanza tags and refuses one that is not post-quantum. The age header MAC binds the stanzas only for a holder of the file key, so a stanza tagged as GREASE is not checked, and a member of the audience could hide a legacy stanza there. Only a trusted signer can publish such a file. Classification shows what an honest writer and honest plugins wrote.
3. **An audience key opens its whole epoch.** In 3.0 each value has its own age file key. In a post-quantum vault one key opens every `shared` or group value written in its epoch, including old versions of those values in git history. A member of the audience can read all of them anyway. The difference is a leak of the audience key alone (from memory, say), which exposes the whole epoch, not one value.
4. **A registry entry is on its writer's word.** The bundle's self-signature shows only that the holder of the signing key agrees. The authorizer vouches that the recipient's holder agrees, as a 3.0 member vouches for a registry entry. A malicious authorizer can pair a new member's recipient with a signing key the authorizer holds. Machines that took the entry from the authorizer drop it when the authorizer is removed, and the member's next signed save then needs `murk trust`, with an out-of-band check of the full pair. A machine with no trust records accepts an entry only through `murk trust`, which confirms only the signer's own pair, or through `MURK_TRUSTED_SIGNERS`. `circle authorize` and `group add --member` show the full pair and ask for an out-of-band check, and a member's own murk warns when the vault pairs their recipient with a key that is not theirs. A wrong pair that the authorizer's own machine recorded cannot be replaced there: the member makes a new key, is authorized under it, and the old recipient is revoked.
5. **Audience sizes are public.** Each wrap has one stanza per member, so its size shows the size of its audience. A 3.0 vault shows the same in each ciphertext.
6. **Offboarding needs a member of each group.** Removing a member from the vault gives each of their groups a new key in the same save, so only an operator who can open every one of those groups can do it. Otherwise murk refuses and names a member of each group to ask. With no member reachable, `murk circle revoke --delete-groups` deletes those groups and their values, which owe rotation at their source.
7. **Deleting a group by revoking one of its members.** When no member of a group is reachable, `murk circle revoke --delete-groups` lets a non-member delete the group with all its values in the save that removes one of its members. Every other machine with trust records for the vault refuses that vault, as 3.0's group rule does, until a user there reviews it with `murk trust`, which shows the deleted group, the deleter, the values marked as owing rotation and, when git holds the revision this machine last accepted, the group's values in it. A load under `MURK_TRUSTED_SIGNERS` with no pin and a grant load have no earlier groups to compare, so they accept it, as in 3.0. A group with no member left who is a recipient is deleted without review, as in 3.0. murk cannot check on its own that every deleted value was marked, because it keeps no list of a group's values. The review is the check.
8. **A branch that has not seen a removal.** On a machine that recorded a member's removal from a post-quantum vault, the removal applies on every branch: a branch forked before it neither loads nor saves there until it merges the removal (the merge removes the member and re-encrypts) or the member is re-added on purpose. This costs work for branches made before a revoke, so that nothing written on a stale branch reaches the removed member from such a machine. A machine that has not recorded the removal still encrypts new `shared` and group values on such a branch to keys the member holds, and the member can read those values from that branch's history; the merge with the removal re-encrypts them without the member and marks them as owing rotation. When such a branch cannot be merged (it was signed by the removed member, or it also changed the member list), `murk salvage` shows its values for review on a terminal, labelled untrusted, attributing the signer only through a pair a person verified on this machine or one the user checked out of band for that run (or as UNKNOWN, with only the revision's integrity checked and every value marked for rotation), and marking the ones the removed member could read; such a value keeps its rotation debt when it is added again. Salvage writes nothing and trusts nothing. The cost: salvaging a teammate's branch needs the user to check that teammate's pair out of band on every machine that never verified it; `murk group confirm` verifies a group's pairs ahead of time. The same holds for a removal from a group: once this machine records that R was taken out of group G (its own `murk group rm G --member R`, or a vault or keyed merge it accepted that did so) while R stays a member of the vault, a branch on which R still holds G's key neither loads nor saves here until it merges the group removal (the merge re-seals G's values without R and marks them as owing rotation), or until R is put in G again on purpose (`murk group add G --member R` or `murk trust --re-add R`). A machine that has not recorded the group removal still seals new values of G on such a branch to R's key, as for a removal from the vault.
9. **ML-DSA-44 alone.** Signatures are not hybrid. A break of ML-DSA-44 by classical means would allow forged signatures. Encryption stays hybrid.
10. **A recovery phrase marked by hand.** A post-quantum phrase starts with `pq`. A user who puts `pq` in front of an old legacy phrase makes a post-quantum key from bytes that a quantum computer can recover from the old public key. murk cannot detect this.
11. **One set of trust records per vault on a machine.** A post-quantum vault's trust state on a machine is one file, found by the vault id, and every place of that vault on the machine shares it: every path, clone, worktree and git layout, also after `git mv`, `git init --separate-git-dir`, `git worktree add --relative-paths` or `git submodule absorbgitdirs`. A removal, a trusted signer or a branch mark recorded in one checkout applies in all of them, and a stale clone on a marked branch is refused until it is updated. A clone on a branch with no mark, or on a detached HEAD, is not refused for its age, only by the removal and signer rules. Branch marks are shared by name, so a branch of another clone with the same name shares the mark, its loads can record removals that then hold everywhere, and `murk trust` on it lowers the mark for every clone; outside git the highest mark of any place applies. At a new place, murk writes to the shared records only when the vault loads under them and its history contains a vault this machine accepted; otherwise a person decides at a terminal whether it is the same vault, and a separate vault gets its own id with `murk init --pq --from-copy`. A copy that shares this machine's accepted history (a fork of the repository used as a separate vault), or one that diverges after its first use, is taken for the same vault: its signers and members become trusted for the id at every place, the other vault's members it does not list are recorded as removed until `murk trust --re-add`, and the branch marks move; `murk init --pq --from-copy` gives it its own id, and does not lift a removal this machine recorded unless the key is named with `--re-add`. In agent context a clone that fails the lineage check, or whose place was dropped from the 64 kept, can read but cannot write until a person answers once at a terminal. `--shares-identity-with` is not available for post-quantum vaults. **Deleting local trust files resets trust.** A separate witness file records that the vault id has trust records. If the trust file is lost while the witness remains, murk refuses operator loads, writes and merges of the vault at every place until `murk trust` (while only a pin's marker remains, at that place only), which starts over from the vault alone; a grant load and `murk verify --signature-only` never read it. If the trust file, the witness and the markers are all deleted, the machine is fresh, like a new machine or a 0.15 machine whose pin was deleted. Either way the machine forgets what it recorded: removals (so a stale fork that lists a removed member can be accepted again after `murk trust`), pairs it confirmed out of band, revoked grants and branch marks. These files are local; protect the home directory like the key.
12. **Post-quantum writes need a writable home directory.** Every write of a post-quantum vault takes the trust lock set and writes the trust file, so it is refused with no home directory, a read-only one, or `MURK_NO_SIGNER_PIN` set. Reads keep working.
13. **Kinds never switch, except by a move.** A machine that knew a vault id as one kind refuses a file of the other kind at that id, and `murk trust` does too. The one exception is a move with `murk circle migrate`: a 4.0 file with the same vault id that this machine judges against its 3.x records. A post-quantum vault is never converted back to 3.x. Two vault files with one vault id are refused outright when either is post-quantum.
14. **The counter limit is final for a post-quantum vault.** A post-quantum vault accepted at the largest save counter can no longer be written on that machine, and murk offers no reset of its marks. The way out is a new vault with `murk init --pq`, enrolling the members and adding the values again.
15. **Larger vaults.** A post-quantum key is about 2 KB, a signature about 3.3 KB, and each member about 6 KB (header and `shared` wrap). murk refuses to write a post-quantum vault over 8 MiB, the largest revision its history check reads.
16. **Value records are per machine and per branch.** A machine judges a value only against what it accepted. A fresh clone, a machine whose trust file was lost, a branch with no mark on this machine and a detached HEAD accept an earlier group value in a vault that a member of the group signed, and a member's rotation or a merge's re-seal on a stale branch carries a stale value under a member's signature that is refused only while its digest is retired (256 for each name). Any trusted member can delete another member's private value; the group or `shared` value then applies. A review with `murk trust` changes only the machine it runs on. 3.x vaults have the same limits.
17. **Moving a 3.x vault to post-quantum keys** (built: the handover, the staging, the switch, the judgement of the move on every machine, the review with `murk trust`, the recovery from a losing switch, and salvage of 3.x revisions with the retiring key; SPEC.md, Moving a 3.x vault to 4.0, M1 to M15).
    - **During the window**, from the first handover to the switch, the vault is a 3.x vault and has every 3.x limit, and the move adds these. A member of a group can stage other values for it, as they could write them; every other member of the group whose machine compares the switch with its 3.x revision refuses it, and a machine without a legacy key accepts it only after a review at a terminal outside CI, which still applies every hard check; under CI that review refuses, even with a terminal attached, and the move is recorded there only by a load with the legacy key and the full history, which compares every audience either key opens and lists each audience neither key opens for the first later load that opens it. A dropped or stale statement or staging only delays the switch.
    - **Members whose keys cannot sign.** An `ssh-rsa`, hardware or plugin key cannot hand over. Such a member is revoked before the move and authorized again with a post-quantum bundle after it, and their private values are lost.
    - **A replaced handover.** A machine knows only the statements, removals and re-adds it recorded with this release. A machine whose first recording by this release comes after a member's handover refuses that statement until the member hands over again, so every machine loads the vault with this release before the first handover. One that never saw a replacement accepts a switch made from a revision that still carries the old statement. A member whose new key leaked before the switch replaces it, and after the switch revokes that key and is authorized again with a new bundle.
    - **A forged handover.** The legacy half of a handover is an Ed25519 signature. An attacker who can forge Ed25519 before the switch, with a quantum computer or a stolen legacy key, can hand a member's key over to a key of their own, and machines then accept that new key with the member's standing. murk accepts no handover after the switch, and this cut-off holds on each machine from its own first recording of the switch: a machine that has not yet recorded it judges the first switch it sees. Before that, the check is out of band: compare each new pair in `murk trust` or with `group confirm`, and keep legacy keys safe until the switch. A member whose statement a machine cannot prove is wrapped into a group only after a member of the group compared the new pair, and the new pair counts only by the vouching rule until it is confirmed.
    - **A key the move cannot account for.** A move is refused on a machine while any legacy key that machine's 3.x records hold (a member of the 3.x revision the move was made from, or a key in a group, at a mark or in a deleted-group standing) has neither a handover statement the machine proves nor a removal it recorded. The refusal names the key and the ways forward: the member hands over, or is revoked and the values they could read are rotated. A member whose handover the machine cannot prove is accepted only by a review at a terminal, on the word of the switch's signer, and never under `--yes`, in agent context, under `MURK_STRICT`, under CI (even with a terminal attached) or with no terminal. A key with no statement and no removal blocks the move on that machine until one of the two happens; no review takes it, so no deleted-group standing loses a member at the move. An unmerged branch that added a member can block the move on a machine that loaded it, until the member is revoked there or the branch is merged and the member hands over.
    - **An audience a machine could not compare at the move.** The first load of the move on a machine compares only the audiences its keys open. A group the operator was not in, and other members' private values, are listed in the machine's trust file, and the first later load there that opens one compares it with its 3.x revision before it shows any of its values; a change is refused. So a switcher who changed the values of a group cannot have them used later on a machine that could not check them at the move. `murk init --pq --from-copy` runs the same comparison before it carries such an audience into a new vault id. When no legacy key at hand opens the group's 3.x side (a member added to the group after the move, say), its values are shown or copied only after a review at a terminal accepts them uncompared, on that person's word; never under `--yes`, in agent context, under `MURK_STRICT`, under CI (even with a terminal attached) or with piped input. When the checkout's history no longer holds the switch and its 3.x revision, or holds others than the recorded ones, nothing shows them, with or without a legacy key and whatever a review answers, until the recorded history is fetched. Two readers stay outside the rule: `murk salvage` shows a revision's values by design, as an untrusted read at a terminal, and a keyed merge by a member of such a group merges and re-seals its values without showing them; the merged vault's audience stays listed, and its later comparison opens the recorded switch, not the merge.
    - **The legacy key after the switch.** The first load of the move on each machine needs the legacy key (`--retiring-key`), which then sits in that command's memory and in the file it names. Keep each legacy key protected until every machine has recorded the move, and after that, as long as its 3.x history needs reading with salvage.
    - **A machine that cannot judge the move.** A shallow clone, or a machine whose history does not hold the 3.x revision the move was made from, refuses the move until a person reviews it with `murk trust` at a terminal. A fresh machine has no 3.x records and accepts the move as any first trust. A place with no 3.x pin on a machine that holds one elsewhere for the vault id is reviewed at a terminal against a pin the person chooses; the removals that any pin records still apply.
    - **What the move cannot reach.** The records of a move do not stop murk 0.15.x, a machine that never runs this release, or an agent grant from reading the 3.x revisions their legacy keys open. A git fast-forward that never runs the merge driver brings the switch in unjudged; the next load judges it.
    - **Open branches.** After the switch, a 3.x branch neither loads nor merges on a machine that recorded the move. Its values are read with `murk salvage --retiring-key` and added again by hand. A removal recorded on any branch blocks the handover of the removed key until it is merged into the branch that moves.
    - **The cost.** Every member takes part, every grant and every `MURK_TRUSTED_SIGNERS` entry is replaced, and every value owes a rotation at its source.
18. **Whoever types at the terminal answers.** A review trusts the terminal, not the person: a program that drives it (a pseudo-terminal, or a Windows pseudoconsole such as a terminal emulator, an IDE's terminal or an SSH server hosts) answers as the person would, and murk cannot tell them apart. A terminal that counts is not proof that anyone is at it. murk does not check the input desktop, so on Windows a shown console window on a signed-in user's desktop counts while the workstation is locked or no one is at it, and so does a pseudoconsole a program opens with no user behind it. There a command that asks waits until it is answered or killed, as on Unix at a terminal no one watches.

## Trust boundaries

```
┌─────────────────────────────────────┐
│         Developer machine           │
│                                     │
│  ~/.config/murk/keys/ ── secret key │  ← Trust boundary: local machine
│  MURK_KEY in memory ── during ops   │
│                                     │
└──────────────┬──────────────────────┘
               │
               ▼
┌─────────────────────────────────────┐
│          Git repository             │
│                                     │
│  .murk file:                        │
│    Header (plaintext) ── secret     │  ← Public: anyone with repo access
│      names, descriptions, recipient │
│      keys                           │
│    Values (encrypted) ── per-value  │  ← Protected: requires MURK_KEY
│      age ciphertexts                │
│    Meta (encrypted) ── MAC, names,  │  ← Protected: requires MURK_KEY
│      groups, grants, pins, signers  │
│                                     │
└─────────────────────────────────────┘
```

**What crosses the boundary encrypted:**

- secret values
- inside the meta blob: recipient display names, the MAC and its key, group membership, grant metadata (name, scope, TTL, issuer), GitHub key pins, the signer registry and, for a vault last written by murk 0.13 or earlier, its v1 signature
- a separate `agents` blob, encrypted to each grant's key alone, which holds that grant's own record.

**What crosses the boundary in plaintext:**

- secret names, descriptions, example values (set with `--example`) and tags
- each secret's created, updated, rotation-interval, expiry and `revoked_at` values
- the agent allow-tag policy
- group names and which secrets belong to which group
- recipient public keys, including each grant's ephemeral key
- which recipient key holds a private ciphertext for which secret, which also reveals the scope of a grant's key
- vault metadata (name, version, creation date, repo URL, vault id, save generation)
- the vault signature.

The vault metadata is readable by anyone but covered by the MAC and the signature, so it cannot be rewritten undetected.

**What the stored key is bound to.** `murk init` names the key file it writes after the vault's absolute path. murk does not use that name at run time, because it takes its key only from `MURK_KEY` or `MURK_KEY_FILE`. So the key file does not bind the key to one directory. If the loaded key is a recipient of a vault, murk opens that vault wherever it sits. The trust check stops a vault that an attacker supplies (see [Vault signatures](#vault-signatures)). The load path checks the signer before it returns any value. A machine with no trust pin and no `MURK_TRUSTED_SIGNERS` refuses a vault until the user runs `murk trust`.

Git worktrees show where the file name still matters. A worktree puts the same committed vault at a different absolute path, so its key file name differs from the main checkout's. The locate step of `murk init` and `murk agent check` looks for the same vault's key file in a sibling checkout of the same repository. It checks only that the file exists, and it never reads the key. A `.git` entry is a file any local process can write, so murk treats the worktree relationship as untrusted input. It verifies the relationship in both directions against git's own metadata:

- the vault's checkout must be one the repository records
- each sibling must point back at the same common directory.

A directory that merely claims kinship finds no stored key.

When this step finds a stored key, `murk init` under `MURK_STRICT` and in agent context prints no key path and writes nothing.

These rules guard against accidents. They do not contain a process that runs as you: such a process can read `~/.config/murk/keys` itself, and only OS isolation stops it (see [Agent feature limits](#agent-feature-limits), limit 3).

## GitHub SSH key onboarding

`murk circle authorize github:USERNAME` fetches SSH public keys from `https://github.com/USERNAME.keys` without authentication. That introduces trust assumptions:

**You trust GitHub as a key directory.** The keys GitHub returns are whatever the user has uploaded to their account. If an attacker compromises a GitHub account and adds their own SSH key, `murk circle authorize github:attacker` would grant them access to vault secrets.

**You trust that the GitHub username belongs to who you think it does.** There is no out-of-band verification. Authorizing `github:alice` means trusting that the GitHub user "alice" is your teammate Alice. For most teams this is reasonable: you already trust teammates' GitHub accounts for code review and merge access.

**TOFU (trust on first use) pinning.** The first successful `murk circle authorize github:USERNAME` records the SHA-256 fingerprints of the fetched keys in the encrypted vault meta. Later `murk circle authorize` runs against the same username refuse to proceed if any fingerprint was added or removed upstream, unless `--force` is passed. This catches GitHub key rotation, benign (a teammate rotated their key) or malicious (an attacker added a key to a compromised account), and surfaces the diff for a human to decide.

- The pin covers the full upstream key set, including `ssh-rsa` keys murk will not authorize, so rotation is still detected even when no new recipient ends up in the vault.
- A fingerprint is the SHA-256 of the decoded key blob, the value `ssh-keygen -l` and GitHub's key settings show, so a key in the diff can be checked against either.
- Pins written before 0.14 hashed the key text instead. They still match, and the next `murk circle authorize` rewrites them.
- Usernames match regardless of case, including when murk compares pins during a merge. `murk circle revoke github:USER` lists and removes every key labeled `USER@github` in any case, including labels from `--name` or SSH key comments, and asks first if more than one key matches unless you pass `--force`.

**SSH keys in the vault are just longer pubkey strings.** The vault format is unchanged: `vault.recipients` stores `ssh-ed25519 AAAA...` strings alongside `age1...` strings. Every existing integrity protection (MAC, per-value encryption) applies equally to SSH recipients.

**Acceptable risk profile.** For a team secrets tool, trusting GitHub as a key directory is a reasonable trade-off. You are already trusting your teammates with code access, CI credentials, and production deployments through the same GitHub accounts. The alternative, manual key exchange, has worse security properties in practice, because teams resort to sharing keys over Slack or email.

## Merge driver

murk includes a git merge driver (`murk merge-driver`) that performs three-way merges on `.murk` vault files at the ciphertext level. It decrypts a secret value only to compare plaintexts when both sides re-keyed (below), and never writes one.

**Trust assumptions:**

- Without a key the merge driver cannot verify anything. With a key it authenticates the common ancestor, ours and theirs first (see **Merge laundering** below). Every result is checked again on the next load.
- When both branches changed the vault, a recipient added or removed on only one side is a merge conflict. Both sides must agree on recipient changes for a clean merge. When only one branch changed the vault, git takes that branch's file and does not run the driver (see below).
- When neither side changed the recipient set, secrets merge secret by secret. A secret that one side adds or changes while the other side leaves it alone is accepted, and the two sides may add or change different secrets. A secret that both sides change is a conflict.
- If both sides changed the recipient set in the same way, every ciphertext differs from the ancestor. So the driver decrypts each secret both sides kept and compares plaintexts, slot by slot.
  - A value changed on one side takes that side.
  - A value changed differently on both sides is a conflict.
  - A value this key cannot read is a conflict, and so is any difference when the ancestor is not one a trusted signer signed.
  - Without a key, every such secret is a conflict.
- If only one side changed the recipient set, that is already a recipient conflict.
- When it can resolve a key (`MURK_KEY` or `MURK_KEY_FILE`), the driver decrypts the meta blobs of both sides. The driver gets the environment of the `git merge` or `git pull` that runs it, so run that command in a shell that has the key loaded. Then:
  - It merges recipient names as a union (ours wins).
  - Groups, grants, GitHub pins and the signer registry merge three-way: a removal or change on one side wins, and a change on both sides is a conflict.
  - A grant changed on both sides is a conflict and is dropped.
  - An agent key left without a grant after the merge is removed from the recipients, along with its scoped values, and flagged. Its holder must be granted access again.
  - A conflicting GitHub pin or signer entry keeps ours.
  - Names, group members, grants and signers for recipients that are gone are dropped.
  - A grouped value that one side encrypted to a group member the merge removed is a conflict.
  - It then re-encrypts the meta with a new MAC key and a recomputed MAC, and signs the merged vault with the merging key (a key that cannot sign leaves it unsigned).
- Without a key, the driver cannot rewrite the meta, so it keeps ours' meta.
  - If there are no merge conflicts, it exits 1 without writing, and git reports a conflict, when any of these hold:
    - the merged secrets, recipients, schema or policy differ from ours
    - theirs changed the encrypted meta (any murk write re-encrypts it)
    - theirs' save counter or vault id differs from both base and ours
    - the merged save counter is above 2^53 - 1.
  - If there are merge conflicts, it writes the merged result and exits 1, and that result may fail the integrity check.
  - Either way, abort the merge (`git merge --abort`) and run it again with your key available.
  - The merge completes without a key only when all of these hold:
    - the merged secrets, recipients, schema and policy equal ours
    - theirs did not change the encrypted meta
    - theirs' save counter and vault id equal base's or ours'.

**What the merge driver prevents** when both branches changed the vault (git runs a merge driver only then). The merge driver is a safety net for concurrent vault edits, not a substitute for branch protection.

- Silent recipient removal (one-sided removal → conflict)
- Silent recipient injection (one-sided addition → conflict)
- Secret value conflicts from independent edits to the same secret

**What the merge driver does not prevent:**

- A trusted signer's change on one side is merged. The driver cannot tell a teammate's legitimate edit from a malicious one by the same key (see [Vault signatures](#vault-signatures), what it does not prevent, item 1).
- A vault change on one branch only. git runs a merge driver only when both branches changed `.murk`. When the target branch did not change it (the usual pull request flow), git takes the other branch's file as it is. So a recipient added or removed there merges with no conflict. The next load still checks the signature, the signer and the counter, so an outsider cannot bring in a vault that no trusted signer signed. A genuine revision from a stale fork still loads (see [Vault signatures](#vault-signatures), what it does not prevent, item 10). Review the change yourself against the commit you had before the merge or pull: `murk diff ORIG_HEAD`. git sets `ORIG_HEAD` to that commit, also when it fast-forwards. Run it right after the pull or merge, before another pull, merge, rebase or reset moves it, or save the commit id beforehand and diff against that.
- A genuine older revision merged as theirs: a revision from a stale fork, or a change that ours already undid. Both pass the driver's checks, and the merge reverts later changes on ours (see [Vault signatures](#vault-signatures), what it does not prevent, items 10 and 11).
- A rollback hidden in a merge where both sides are 0.13-era, on a branch with no 0.14 mark on this machine. A 0.13 vault has no save counter and no vault id, so the driver cannot tell an older revision or another 0.13 vault from the current one.
  - The driver judges a 0.13-era side like a load of it on the branch it merges into.
  - It refuses the side where that branch has a 0.14 mark (outside git: where the pin holds a vault id or counter). There only the common ancestor may be 0.13 history.
  - A side with only one of the two fields, or with a vault id that differs from the pinned one, is refused whenever the pin holds a vault id or counter.
  - On a branch with no 0.14 mark, a 0.13-era side is refused only when it changed the vault and the other side has a 0.14 save. An example is a branch that has not saved the upgrade yet (merging it gives no mark).
  - Once the pin holds a vault id or counter, a 0.13-era side is refused too, unless the user accepted that copy on the branch with `murk trust`: it is read-only. That refusal writes nothing to the working file, and git keeps ours.
  - A 0.13 ancestor with two 0.14 sides still merges.
  - So the window stays open only on a machine whose pin holds neither, and for a copy the user accepted.

**Merge laundering.** An attacker with write access to a branch can replace ciphertexts with values encrypted to the (public) recipient keys and recompute the MAC. A keyed merge therefore authenticates all three inputs before it merges anything.

The common ancestor must pass its MAC and signature checks. Then it is an authority on what changed only when all of these hold:

- the merging key can read it
- it is signed
- its signer is in this machine's current trusted set (or `MURK_TRUSTED_SIGNERS`), and was not recorded as removed
- it is the same vault as the pin and both sides.

With an authority, the merge is three-way. Without one, the merge is two-way: every difference between ours and theirs is a conflict, and the merge keeps ours (apart from the agent policy cut of a 3.x vault) and signs nothing. A two-way merge with no differences (its content equals ours) is clean after the agent policy cut of a 3.x vault, and is signed when the merging key can sign, unless that cut leaves a grant with no key: then the merge stops with a conflict. An unsigned, forged or unreadable ancestor, and one that a removed member signed, therefore cannot decide what counts as a change. The one exception is a merge where ours and theirs are both murk 0.13 files: it merges three-way over the ancestor as it is.

The keyed merge then checks ours and theirs the way a load does:

- the MAC
- a valid signature
- a signer this machine trusts, not a grant key
- the same vault id, and no second vault file with that id in the checkout
- the vault id and minimum in `MURK_EXPECTED_VAULT`, when it is set
- a counter above the common ancestor's, for a side that changed the vault
- group changes signed by a group member.

**An input that fails.** When the ancestor, ours or theirs fails its checks, the merge writes nothing. The working file stays ours byte for byte, the driver exits non-zero, and its message names the input that failed. Nothing is signed and the pin does not change. An input that murk cannot parse is the exception: a vault saved with a byte-order mark, as UTF-16, in a newer format or with damaged JSON. The driver then writes ours and theirs between conflict markers. That file never loads as a vault, so `git add` cannot resolve it to one side by accident.

**The merge result.** Before it signs, the driver checks the merged vault the way a load on this machine would. When this machine would refuse it, the driver writes nothing and says "this machine would refuse the merged vault, so murk does not sign it", with the reason. One case is a member's first write: when this machine has not confirmed the member's own signing key yet, a merge cannot be that member's first signed write. Make one ordinary save first, then merge. The driver also stops with a conflict when the merge changes a group's membership and the merging key is not a member of that group, and when the merge leaves a group that holds values with no member who is a recipient. A load of the result would accept the merging key's signature for any group the merging key is in, but the sides are judged against the common ancestor, and the ancestor is judged without this machine's groups. So each change the result makes to the groups this machine accepted must also be made by ours or theirs: a side signed by a member of the group, numbered after this machine's last change to that group, whose state differs from the common ancestor's. The ancestor never vouches for a group change, and the merging key's signature vouches for no group membership or value change the merge carried. A changed group value, or a change to the merging key's own personal value, needs a side signed by a member of the group (by the owner, for a personal value) whose value differs from the common ancestor's. Otherwise the merge stops with a conflict: "the merge changes the membership of group G from what this machine accepted, and no side that holds the change is signed by a member of G", which names `murk trust --vault` as the way to accept the change after review. A branch cut before a group change usually merges cleanly: the side that made the change wins the three-way merge. It does not when both sides keep the older groups under a non-member's signature, and that merge stops with the conflict.

**A stale vault a member signed.** A merge credits a change to group G only to ours or theirs, signed by a member of G, numbered after this machine's last change to G, whose state differs from the common ancestor's; the ancestor never vouches. A member's own save on a branch from before a change to G does not pin that branch's membership of G on the member's machine: an own save replaces only the groups it changed, and records only the values it changed. So a branch tip a member signed before they removed someone, or before someone was added, only carries that older state and vouches for nothing, also when the member saved on that branch. Neither does the vault of such a save committed again on a parent of a writer's choosing: a merge result that puts back a member this machine accepted leaving a group, or holds a value its record for the branch replaced, is a conflict whatever the sides' signatures. The cost: a merge of two branches that both only carry a member's group change this machine has not accepted yet is a conflict. Load the branch that holds the change (if this machine accepted that branch before and its vault is above that branch's mark), or review it and run `murk trust` on that branch.

A merge with field conflicts gets no new MAC and no signature and keeps ours' meta, so the written file normally fails the next load. It still holds the merge of both sides' secrets and recipients, and the agent policy cut of a 3.x vault, so it is only a conflict file. Resolve the conflict by taking one side (`git checkout --ours` or `--theirs`) and redoing the other side's changes with murk, not by editing the file.

**Post-quantum vaults (draft).** A conflicted merge of a 4.0 vault differs. Its file keeps ours' envelopes and only values under ours' current epochs; a value under another epoch is dropped from the file, and the conflict names the secret and the side so it can be read on that side and added again by hand. The file loads only when nothing of theirs got through, and then it is ours' bytes. A clean keyless merge exits 0 only when the result's signed view is ours'. So a merge that exits 1 may leave the working file as ours' signed vault, which still loads: the other side's changes, a removal included, are not applied, and the file is no evidence that a member was offboarded. Until someone resolves the conflict and commits a vault that applies the removal, that file keeps the removed member in its audiences and its trust rules as they were on ours. See SPEC.md "Merges in a 4.0 vault".

When the inputs and the result pass, the merged vault is signed by the merging key, so it loads without a re-signing step. A key that cannot sign leaves it unsigned, and teammates' machines then refuse it until someone reviews it and runs `murk trust`. The driver writes the result under the pin lock (see **Publishing a vault** under [Vault signatures](#vault-signatures)). It writes no pin. The next load records the result.

**Merges and removed keys.** A merge side signed by a key this machine recorded as removed is refused. A side that lists a removed key that the authority ancestor does not list is refused, at any generation. A merge result that lists a removed key where the removal applies is a conflict. On a branch this machine accepted before the removal reached it, a result that lists the key is a conflict unless a side numbered above the removal lists it.

**Merges and revoked agent grants.** A merge result that holds a grant record for a key this machine holds as a revoked grant, or lists that key as a plain recipient, is a conflict, and nothing is signed.

*Residual:* a merge side that sets a secret back to an older ciphertext, signed by a trusted signer, looks the same as a normal edit by that signer and is accepted. The driver cannot tell a deliberate edit from a replayed older value. Only review of the merged branch catches it. Limits 8, 10 and 11 under [Vault signatures](#vault-signatures) state what else a merge or cherry-pick of genuine revisions can bring back.

**Recommendation:** Protect your main branch with required reviews and commit signing. Run `murk setup-merge-driver` again after upgrading to 0.14 so git passes the vault path (`%P`).

**Merge `.murk` locally, with your key.** Server-side merges (the GitHub merge button, merge queues, bot merges) run a plain text merge and never invoke the murk merge driver. When both branches changed `.murk`, they either conflict or produce a vault whose integrity or signature check fails, and murk 0.14.0 and later refuse to load it. Do not resolve `.murk` conflicts in the GitHub web editor.

## Supply chain

**Binary distribution:** Release binaries are built in GitHub Actions, checksummed (`SHA256SUMS`), and signed with Sigstore build provenance attestation ([SLSA Level 2](https://slsa.dev)). Provenance is in [in-toto/SLSA v1](https://slsa.dev/provenance/v1) format, covering the release binaries and `SHA256SUMS`. The npm and PyPI packages carry their own provenance. The crates.io `.crate` is attested by the release workflow (from 0.13.0) and attached to the GitHub release. Earlier crates can be reproduced from the signed tag. See [VERIFYING.md](VERIFYING.md) for per-channel details and the tag-signing key. Verify one downloaded binary at a time with:

```bash
gh attestation verify murk-v<version>-<target>.tar.gz --repo interrupted-sh/murk \
  --signer-workflow interrupted-sh/murk/.github/workflows/release.yaml \
  --source-ref refs/tags/v<version>
```

`--repo` and `--signer-workflow` pin the repository and the release workflow. `--source-ref` pins the release tag, so a genuine older archive renamed to a newer release name does not verify. `--owner` alone accepts an attestation from any repository of the organization.

Earlier releases name an older repository in their provenance. That is `interrupted-inc/murk` for 0.10.2 to 0.11.0 and `iicky/murk` for 0.3.1 to 0.10.1. See [VERIFYING.md](VERIFYING.md) for how to verify them.

**Install script:** `install.sh` downloads the binary archive and `SHA256SUMS` and checks the checksum before it extracts anything. The checksum comes from the same release as the archive, so it catches corruption, not a tampered release.

- When `gh` is installed and logged in, the script runs `gh attestation verify` pinned with `--repo`, `--signer-workflow`, `--source-ref refs/tags/<tag>` and `--deny-self-hosted-runners`. It checks against the identity that built that tag (`iicky/murk` up to v0.10.1, `interrupted-inc/murk` for v0.10.2 to v0.11.x, `interrupted-sh/murk` from v0.12.0).
- A check that runs and fails always stops the install, with no prompt and no bypass hint.
- If `gh` is missing or no github.com login can be confirmed, the check cannot run. On a terminal the script then asks "Install anyway? [y/N]" (the default is no). Without a terminal (CI, a docker build) it stops unless `MURK_SKIP_ATTESTATION=1` is set.
- Releases before v0.3.1 have no attestation and are refused unless `MURK_SKIP_ATTESTATION=1` is set.
- `MURK_SKIP_ATTESTATION=1` skips the check entirely. It is not recommended. The install smoke test uses it.
- A plain-HTTP `MURK_BASE_URL` is refused.

**Dependencies:** murk depends on [age](https://age-encryption.org/) (via the `age` crate) for encryption, on `blake3` and `ed25519-dalek` for its integrity MAC and signatures, and on standard Rust crates for CLI, serialization, and I/O. `cargo deny` checks licenses, bans and sources on every pull request, and advisories on pushes and dependency changes. Every third-party `uses:` step in CI is pinned to a full commit SHA.

**Test hooks:** the `test-hooks` Cargo feature, which lets a test stop a save part way, is off in every release build. A build with the feature and without debug assertions does not compile, and a test checks that the shipped binaries do not contain its variable name (SPEC.md, "Test hook for interrupted saves"; post-quantum vaults, draft).

**Cargo.lock:** Committed and used for reproducible builds (`--locked` in release workflows).

## Key compromise scenarios

| Scenario | Impact | Mitigation |
|----------|--------|------------|
| `MURK_KEY` leaked | Attacker can decrypt all shared secrets and the owner's private secrets | Revoke the compromised key, rotate all secrets, re-authorize with a new key |
| `.env` containing an inline `MURK_KEY` committed to git | Same as key leak, but the key is now in git history | Remove from history (`git filter-repo`), revoke, rotate |
| Recovery phrase exposed | Attacker can derive the secret key | Same as key leak |
| Recovery phrase of a post-quantum key exposed | Attacker can derive the secret key and its ML-DSA-44 signing key | Same as key leak |
| `pq` put in front of a legacy recovery phrase | The post-quantum key uses bytes that a quantum computer can recover from the legacy public key | Never do this. Make a new key with `murk init --pq` |
| Audience key leaked (post-quantum vault) | Attacker can read every `shared` or group value written in its epoch, current and in history | A membership change of that audience makes a new key. Rotate the values at their source |
| Repository made public | Secret names and encrypted values exposed. Values remain safe if keys are secure | Rotate secrets as a precaution if secret names alone are sensitive |
| Recipient revoked | Revoked user retains access to historical versions in git. A genuine revision from a stale fork can undo the rotation. On a machine that did not record the removal, or that runs an older murk component, it can also list them again ([Vault signatures](#vault-signatures), what it does not prevent, item 10) | Rotate all secrets that the revoked user had access to. Review later vault changes with `murk diff` for a recipient or value that came back |
| GitHub account compromised | Attacker could be authorized via `github:USERNAME` if the vault owner runs `murk circle authorize github:USERNAME` after compromise. TOFU pinning detects later key changes for an already-authorized user | Verify teammate identity before the first authorize. Investigate the diff when `murk circle authorize github:USERNAME` reports pinned-key changes. Revoke and rotate if compromise is suspected |
| SSH private key leaked | Attacker can decrypt all secrets the SSH key was a recipient for | Revoke the compromised SSH key from the vault, rotate secrets |

`murk init` writes only a `MURK_KEY_FILE` path to `.env`, not the key. Committing that file exposes a local path, not a key. An existing `.env` may still hold other secrets.

## Cryptographic properties

murk uses age for all encryption and decryption. It does not implement custom cryptographic primitives. It defines a vault format and a BLAKE3 keyed integrity layer on top of age.

- **Encryption:** age v1 (X25519 key agreement, ChaCha20-Poly1305 payload encryption). The key agreement is not post-quantum (see [Non-goals](#non-goals)). A post-quantum vault (draft) wraps one 256-bit key for `shared` and for each group with age's hybrid `mlkem768x25519` recipients only, and seals each value of that audience under it with XChaCha20-Poly1305. Private values and grant copies are hybrid age files to one recipient. Every ciphertext carries a binding of the format, the vault id, the audience, the epoch, the slot and the secret name, as AEAD associated data or as a prefix checked after decryption (see [Post-quantum vaults](#post-quantum-vaults))
- **Per-value encryption:** each secret value is encrypted independently with a fresh age file key
- **Recipient types:** age x25519 keys (`age1...`), SSH keys (`ssh-ed25519`, `ssh-rsa`) and age plugin identities such as YubiKey or Secure Enclave (`age1yubikey1...`). age handles all three natively. murk refuses `ssh-rsa` unless `--allow-ssh-rsa` is passed.
- **Integrity (tamper-evidence):** BLAKE3 keyed MAC, stored inside an age-encrypted meta blob. It covers secret names, all encrypted values (shared, grouped, private), the recipient set, schema, group definitions, grants, policy, revocation markers and the header identity fields. Older MAC versions, including legacy SHA-256, are accepted on load for vaults written before 3.0.
- **Integrity (authorship):** Ed25519 signature over the vault file without its `sig` field (signed view 2). Age keys sign with an Ed25519 key derived from the age key through a domain-separated BLAKE3 KDF (`blake3::derive_key`). Its verifying key is published in the meta's signer registry. ssh-ed25519 keys sign natively. murk 0.13 and earlier wrote v1 signatures with the same derived key. Those are still verified, against a pinned verifying key. A post-quantum vault (draft) is always signed, with ML-DSA-44 (FIPS 204) over signed view 3. The ML-DSA-44 key is generated from a BLAKE3 `derive_key` of the member's post-quantum seed, and its verifying key is published in the header's `bindings`. It has no MAC
- **Trust anchor:** a per-repository local trust pin (trusted signers and their verifying keys, grant keys, group membership, vault id, per-branch save counters, and the pre-0.14 copies the user accepted) with its sidecar file (removal records, revoked agent grants, deleted groups and retired vault paths), or `MURK_TRUSTED_SIGNERS`. Never derived from the vault being checked. For a post-quantum vault (draft) the anchor is one trust file per vault id on the machine, `pq-<vault id>.json` in the pin directory, shared by every checkout of the vault, written by atomic replace under a lock keyed by the vault id and holding every trust fact for that vault, with a separate loss witness; the pin then holds only a marker of the vault's kind.
- **Key derivation:** BIP39 mnemonic (256 bits of entropy) → direct Bech32 encoding → age identity. There is no intermediate hash: the same bytes make the same key. The Ed25519 signing key derives from those same bytes, so the recovery phrase recovers both. SSH keys use their native format. A post-quantum phrase is the marker word `pq` and 24 BIP39 words of the 32-byte post-quantum seed. A phrase without the marker always restores a legacy key
- **Fingerprints (post-quantum vaults, draft):** SHA-256 over `murk.recipient.fp.v1`, a zero byte and the canonical recipient string, and over `murk.signer.fp.v1`, a zero byte and the verifying key. Pins, grant anchors and `MURK_TRUSTED_SIGNERS` name a signer by the pair

The MAC binds independent age ciphertexts together, so accidental corruption or naive tampering is caught. Because its key travels in the (re-encryptable) meta blob, it does not stop a deliberate repo-writer. The signature does, together with the trust pin that decides whose signature counts.

## Secure design principles

This section applies the eight design principles of Saltzer and Schroeder ("The Protection of Information in Computer Systems", 1975) to murk. Each entry says what murk does, where in the code it does it, and where the principle is only partly met.

**Economy of mechanism.** murk implements no cryptographic primitives. Encryption and decryption go through the `age` crate (`src/crypto.rs`), the integrity MAC is keyed BLAKE3 (`src/mac.rs`), and signatures are Ed25519 (`src/signing.rs`). The vault is one JSON file, parsed in one function (`vault::parse` in `src/vault.rs`). The CLI and the Python and Node bindings all load a vault through the same function (`load_vault` in `src/load.rs`, called from `src/python.rs` and `node/src/lib.rs`).

*Partly met:*

- The format carries several MAC versions for backward compatibility. These include unkeyed legacy `sha256:` and `sha256v2:` MACs that are still accepted on load and flagged as legacy (`verify_mac` in `src/mac.rs`, `resolve_meta_state` in `src/load.rs`).
- The agent features (grants, policy, MCP server, output masking) add mechanism that the core encrypt/decrypt path does not need.

**Fail-safe defaults.** When murk cannot establish that an operation is safe, it refuses it:

- Key resolution returns an error instead of guessing. If `MURK_KEY` and `MURK_KEY_FILE` are both set, murk stops and asks you to unset one. It does not pick one (`env_key` in `src/env.rs`). A `MURK_KEY_FILE` that is set but unreadable is an error, not a fallback to another key. With neither set, the command fails with `no key configured`. The key resolver does not look for a stored key, and it never reads `.env`. `murk init` and `murk agent check` only check whether a stored key exists. They never read it. This holds in every context, including `MURK_STRICT` and `MURK_AGENT` (`resolve_key_with_source` in `src/env.rs`).
- Loading fails in these cases (`resolve_meta_state`, `check_signature`, `decrypt_vault` and `load_vault` in `src/load.rs`, `check_grant_expiry` in `src/policy.rs`, `vault::parse`):
  - the vault has secrets but no meta or an empty MAC
  - the MAC does not match
  - a signature is present but invalid
  - a pinned signer's verifying key changed
  - a grant bound to the loading key has expired or has an unreadable expiry
  - the vault's major version is unknown.
- `murk agent exec` refuses a key that is not an agent grant unless `--allow-operator-key` is passed. It decides by the key's identity once the vault is open, and before a secret is resolved (`cmd_exec` in `src/commands/exec.rs`).
- The MCP server's `murk_exec` tool is removed unless `--allow-exec` is passed (`MurkMcp::new` in `src/mcp.rs`).
- `ssh-rsa` recipients are refused unless `--allow-ssh-rsa` is passed (see [SECURITY.md](SECURITY.md)).
- Under an agent policy, a secret without an allowed tag is refused, and an empty allow-list refuses every secret (`check_agent_keys` in `src/policy.rs`).

An unsigned vault, a stripped signature, a signer this machine does not trust, a grant-key signer, a rolled-back counter and another vault's id are all refusals in the library load path. There is no flag to accept them other than the explicit `murk trust` step (`assess` in `src/trust.rs`, `load_vault` in `src/load.rs`). Some refusals `murk trust` never accepts: a vault that `MURK_EXPECTED_VAULT` does not name, two vault files with one vault id (only `--shares-identity-with` chooses one), and a revoked agent grant (only `--re-add` re-admits it).

*Partly met:* a key that cannot sign loads an unsigned vault with a warning, once this machine has accepted the vault, and `MURK_NO_SIGNER_PIN` stops pin writes (with no pin, trust then comes only from `MURK_TRUSTED_SIGNERS`). See [Vault signatures](#vault-signatures).

**Complete mediation.** murk checks integrity again on every load. It keeps no record that a vault already passed. The trusted `load_vault` path checks integrity before it returns decrypted values:

- For a non-grant key, `decrypt_vault` verifies the MAC and the signature before it decrypts any secret value.
- A grant key cannot read the meta, so it verifies only the signature, against the signers in its key file, before it decrypts its own record and values.
- Either way the expiry of every grant bound to the loading key is checked.
- `load_vault` then applies the trust check (`src/load.rs`, `src/trust.rs`), and write commands load through it too.

`murk agent exec` always checks the agent policy before any value reaches the child process. Plain `murk exec` checks it only under self-scope (`MURK_SELF_SCOPE`, or an agent context) (`cmd_exec` in `src/commands/exec.rs`, `self_scope` in `src/hardening.rs`). The MCP server calls `enforce_agent_policy` (`src/policy.rs`) on every `murk_plan`, `murk_get` and `murk_exec` call (`src/mcp.rs`). That call re-checks grant expiry against the current time, and for `murk_get` and `murk_exec` also the policy's tag allow-list. Before every tool call, the server reads the vault file and compares its BLAKE3 hash with the loaded one. On a change it first checks the new bytes' signature against the signers in the grant's key file (`verify_grant_signature` in `src/load.rs`). It keeps the highest save counter it has seen with a valid signature, even from a vault the grant can no longer load, such as one written by a revoke. It refuses a vault with a lower counter, a vault with the same counter and another signature (a fork), and another vault's id (`Floor` in `src/mcp.rs`). Then it loads those same bytes through the full load path, with the grant key it started with, and keeps the new state only if that load passes. Otherwise the call fails (`VaultWatch::current` in `src/mcp.rs`, `load_parsed_vault` in `src/load.rs`). So a revocation, a policy change or tampering on disk applies to the next call, and writing the pre-revoke file back does not undo a revoke the server has seen. The floor is in memory: a restarted server, or one that made no call between the revoke and the write-back, accepts the older signed file, as any grant load does. A grant key still decrypts older vault versions from git history with plain age.

*Partly met:*

- The MCP floor is only as good as the calls that see the vault. Anyone who can write the vault file can put the pre-revoke file back before the server's next call, every time, so a running server never sees the revoke. A restart after the revoke helps when the revoked vault is on disk at that moment, because a server that starts on it refuses to run. Against a writer who keeps restoring the old file, only keeping the agent from writing the vault file closes this. The floor also does not follow git branches: after a branch switch or a checkout of an older vault, a running server refuses every call until it restarts, and its refusal says so.
- Plain `murk exec` with the operator's own key, outside self-scope, applies no agent policy.
- Without a key, the merge driver verifies nothing. The next load checks its result ([Merge driver](#merge-driver)).
- `murk diff REF` verifies the `REF` revision's MAC and signature before it decrypts anything, and always refuses a revision that fails either. It then judges the signer by looser rules than a load.
  - With a trust pin, the signer only has to be one this machine has ever trusted, so a teammate revoked since still verifies.
  - With `MURK_TRUSTED_SIGNERS`, the signer must be listed there.
  - There is no rollback, group-change or downgrade check.
  - When this machine has a pin or `MURK_TRUSTED_SIGNERS`, a revision whose signer fails is refused. When it has neither, `diff` shows the revision under a "not trusted on this machine" warning, and `MURK_STRICT` refuses that.
  - An unsigned revision from before 0.14 is shown with a warning.
  - `diff` reads the trust pin but never extends it.
- Every check is in the murk binary and library, so a recipient who uses `age` directly, or an older murk, is not mediated.

**Open design.** murk's security does not depend on its design being secret. The source is public, the vault format is specified in [SPEC.md](SPEC.md), and this document states what murk does not protect. The only secrets are recipients' private keys. Secret names and the recipient list are public in the vault header by design (see **Secret names are public** under [Non-goals](#non-goals)).

**Separation of privilege.** *Partly met.* murk has no m-of-n control: one recipient's private key is enough to decrypt every shared secret and to write a validly signed vault. Where murk does require two conditions:

- `murk mcp` needs both an agent context (`MURK_AGENT=1`) and a key that is a grant of this vault (`cmd_mcp` in `src/commands/grants.rs`).
- When both branches of a merge changed the vault, a recipient added or removed on only one side is a conflict, so both sides must agree (`src/merge.rs`, see [Merge driver](#merge-driver)). A vault changed on one branch only merges without the driver.
- The GitHub release, the Homebrew tap update and the crates.io publish need a tag on a commit that reached `main` through a merged pull request, under the branch protection that the release workflow checks (`preflight` job in `.github/workflows/release.yaml`). The npm and PyPI publish jobs are separate workflows and do not run it.

**Least privilege.**

- Named groups and private secrets limit decryption to their members, and age enforces this.
- An agent grant is an ephemeral identity that can decrypt only its own grant record and the secrets it was granted. It is excluded from the shared layer and from the meta (`decrypt_vault`, see [Agent grants](#agent-feature-limits)).
- `murk agent exec` and the MCP `murk_exec` tool clear the child's environment and keep only `PATH`, `HOME` and `TERM` on Unix (`cmd_exec` in `src/commands/exec.rs`, `run_command` in `src/mcp.rs`). `run_command` also gives the child a null stdin, a 1 MiB output cap on each of stdout and stderr (a stream past the cap kills the child), and a 120-second timeout.
- Key files are written `0600` through a temporary file renamed into place, so a key never takes the mode of a file it replaces (`stage_key_file` and `write_key_to_file` in `src/env.rs`).
- `murk agent grant --out` and `murk agent init --out` refuse an existing file unless `--force` is passed, before the vault changes (`mint_grant` in `src/commands/grants.rs`, test `agent_grant_key_files_are_never_clobbered_and_always_owner_only`).
- A grant's key file is renamed into place only after the vault is saved, so a failed save leaves an existing key untouched.
- `.env` is created `0600`, and an existing `.env` is set to `0600` before murk writes to it (`write_secret_file` in `src/env.rs`).
- The `~/.config/murk` directories are set to `0700` (`config_subdir` in `src/env.rs`).
- The vault's temporary file is set to `0600` before it is written (`vault::write`).
- The GitHub key fetch follows no redirects, ignores proxy environment variables, times out after 30 seconds and reads at most 1 MiB (`fetch_keys` in `src/github.rs`).
- CI workflow tokens are read-only by default and elevated per job ([SECURITY.md](SECURITY.md)).

*Partly met:* child processes run with the user's full OS privileges. `HOME` is kept, so a child can read `~/.config/murk/keys` directly. Plain `murk exec` without `--clean-env` passes the whole parent environment except `MURK_KEY` and `MURK_KEY_FILE`.

**Least common mechanism.** Mechanisms that users share are kept apart:

- Each value is a separate age ciphertext with a fresh file key.
- A key file that `murk init` writes is named for one vault path (`vault_hash` in `src/env.rs`). murk reads no key from the key store at run time.
- Grant keys are stored in a separate `agent-keys/` directory that the locate step never reports as the operator's key (`agent_key_file_path` in `src/env.rs`).
- Trust pins are kept per repository and vault path (`pin_path` in `src/pins.rs`) and record the vault id. So a pin never vouches for another vault's file, unless both were copied from one murk 0.13 vault and share its derived id. Two tracked vault files with one vault id in a checkout are refused (`shared_identity` in `src/trust.rs`).
- The MCP server uses a stdio pipe, not a network listener.

*Partly met:* all recipients except agent grants share the shared layer and the MAC key, which is why the MAC proves integrity but not authorship ([Audit logging](#non-goals)). Sibling git worktrees of one repository share one identity, and so one key file, when the user points `MURK_KEY_FILE` at it. `murk init` and `murk agent check` look for a sibling's key file only after they verify the worktree relationship against git's metadata in both directions (`sibling_worktrees` in `src/git.rs`).

**Psychological acceptability.** The secure path is the default path. `murk init` stores the key, writes the `.env` pointer that `source .env` or direnv loads, and signs and trusts the vault it creates. `murk add` and `murk rotate` read values from a prompt that does not echo, or from stdin, never from the command line (`resolve_value` in `src/commands/mod.rs`). Errors give one action per line (`resolve_key_with_source`). A trust refusal names the signer's key, the recipient changes, what to review and the `murk trust` step. The trade-offs made for usability are stated in this document: public secret names, sign-when-capable, and a human trust decision on each new machine. *Partly met:* the strictest settings are opt-in. These include `MURK_STRICT`, running agents as a separate OS user, and signed git commits. Since 0.15, the key resolver does not look for the key, so the user loads it in each shell (`source .env`, direnv or a profile export).

## Common implementation weaknesses

This section covers common implementation weaknesses that apply to a local Rust CLI and its bindings, drawn from the CWE Top 25 and OWASP Top 10 and from CWE entries specific to handling secrets. For each one, it gives murk's countermeasure, the evidence, and the known gaps. Denial of service against the CLI is out of scope ([SECURITY.md](SECURITY.md)).

**OS command and argument injection (CWE-78, CWE-88).** murk starts child processes with an argument vector through `std::process::Command` or `tokio::process::Command`. These run without a shell: the user's command in `murk exec` (`cmd_exec` in `src/commands/exec.rs`), the MCP `murk_exec` tool (`run_command` in `src/mcp.rs`) and `git` (`src/git.rs`, `src/init.rs`, `src/commands/git.rs`, `src/commands/verify.rs`).

The editor is the one exception:

- On Unix, `murk edit` runs `sh -c` with the `EDITOR` (or `VISUAL`) value in the script, as git does, so the value can carry arguments (`code --wait`) and leading assignments (`FOO=bar vim`).
- The scratch-file path reaches the editor as a positional argument, not as script text (`run_editor` in `src/commands/editor.rs`).
- The value comes from the user's own environment and carries the same trust as `PATH`.

Vault content never reaches the shell.

The ref given to `murk diff` cannot become a git option. A ref that starts with `-` is refused, it is resolved with `git rev-parse --verify --end-of-options`, and only the resulting commit id reaches later git commands (`vault_at_revision` in `src/git.rs`, test `diff_refuses_a_ref_that_is_a_git_option`).

A repository's own `.git/config` is not trusted, because a working tree unpacked from an archive or a shared volume brings whatever config its author wrote. git is started with `core.fsmonitor` off, hooks pointed at `/dev/null` and no pager. `murk verify` does not check commit signatures when the repository's own config sets `gpg.*`, since that config names the verification program and the allowed signers (`git_command` and `last_commit_signature` in `src/git.rs`, test `repo_git_config_runs_no_program`).

For output that a shell evaluates:

- `murk export` single-quotes each value and escapes embedded quotes (`export_secrets` in `src/export.rs`, test `export_secrets_shell_escaping`). It skips any secret name that is not a valid identifier (`cmd_export` in `src/commands/secrets.rs`, `is_valid_key_name` in `src/lib.rs`).
- The vault name written to `.envrc` is quoted by `shell_escape` (`src/env.rs`, test `write_envrc_escapes_vault_name`).
- Before `cmd_exec` injects variables, it refuses empty secret names, secret names with `=` or NUL, and values with NUL.

*Gap:* the reserved-name list is finite, and `--allow-reserved` lifts it. `murk export`, `murk exec` and `murk agent exec` refuse a secret named like a loader, shell, git or murk setting (`PATH`, `BASH_ENV`, `GIT_*`, `MURK_*` and others, see `is_reserved_env_name` in `src/lib.rs`), and `murk mcp` always refuses it. A recipient who can write the vault can still add a variable that is not on the list, for example `AWS_ENDPOINT_URL`, `GH_HOST` or `HELM_PLUGINS`. `murk export` and `murk exec` then set it for the reader.

**Path traversal and link following (CWE-22, CWE-59).** Untrusted names do not become paths:

- A GitHub username must be 1 to 39 ASCII letters, digits or hyphens before it goes into the URL (`fetch_keys` in `src/github.rs`).
- Stored key file names are hashes of the vault path (`vault_hash` in `src/env.rs`).
- Grant names are limited to letters, digits, `-` and `_` (`validate_short_name` in `src/grants.rs`).

Symlinks are refused:

- At the vault path (`vault::read_with_raw`).
- At key files read through `MURK_KEY_FILE`. Key files are also refused if they are group- or world-accessible (`read_secret_file` in `src/env.rs`, test `world_readable_key_file_rejected`).
- At key files and `.env` on write. On Unix, `.env` is also opened with `O_NOFOLLOW` (`write_secret_file` in `src/env.rs`). A key file is written to a temporary file and renamed into place, which replaces a link planted after the check instead of following it (`stage_key_file` and `write_key_to_file` in `src/env.rs`). `murk init` refuses to replace an existing key file.
- At the lock file, which is opened with `O_NOFOLLOW` (`vault::lock`, test `lock_file_symlink_rejected`).
- At signer-pin files on write. The pin is written to a `0600` temporary file in the same directory and renamed into place, so the write never goes through a link planted after the check (`write_pin_file` in `src/pins.rs`, test `symlinked_pin_is_refused_and_its_target_untouched`).

The key file name that `murk init` and `murk agent check` use hashes the literal vault path, without resolving symlinks, so a symlinked `.murk` does not point at another project's key file (`absolute_vault_path` in `src/env.rs`). *Gaps:*

- The symlink checks look only at the final path component.
- On non-Unix platforms there is no `O_NOFOLLOW` and no file-permission hardening.
- The `.envrc` append and the zero-overwrite in `overwrite_and_remove` (`src/commands/secrets.rs`) open without `O_NOFOLLOW`. The `.envrc` append is guarded only by a prior symlink check.

**Race conditions, TOCTOU (CWE-367).** Vault writes are atomic. murk syncs the temporary vault file and publishes it in the same directory. On Unix, murk then syncs that directory, even for a bare `.murk` path. A failed directory sync warns that the published vault may not survive a crash. Read-modify-write cycles hold an exclusive lock on `.murk.lock` (`vault::lock`). `.env` writes use `O_NOFOLLOW` at open time, so a symlink planted after the check is still refused. Key files are written to a temporary file and renamed into place, which replaces such a link instead of following it. *Gaps:* reads check for a symlink and then open the file by path (`read_with_raw`, `read_secret_file`), which leaves a window between the check and the open. The lock on non-Unix platforms is check-then-create, as `vault::lock` notes.

**Insecure temporary files (CWE-377).** `murk edit` writes the plaintext to a `0600` file made with the `tempfile` crate.

- The file goes in `$XDG_RUNTIME_DIR` if it is set, then in `/dev/shm` if that is RAM-backed, then in the system temporary directory (`cmd_edit` in `src/commands/secrets.rs`, `edit_in_scratch_file` in `src/commands/editor.rs`). When the chosen directory is not RAM-backed, murk warns that the wipe is best effort and suggests a tmpfs or `MURK_STRICT=1`.
- Every return from the editor session overwrites the file with zeros and deletes it (`ScratchFile` in `src/commands/editor.rs`, `overwrite_and_remove` in `src/commands/secrets.rs`). That covers a clean exit, a non-zero exit, an editor that fails to start, a failed read-back, a caught SIGINT, SIGTERM, SIGHUP or SIGQUIT, and an unwinding panic.
- On Unix, murk first stops everything left in the editor's process group (SIGTERM, then SIGKILL after 2 seconds), so no leftover process can save the file again.
- Under `MURK_STRICT`, `murk edit` refuses to run unless the directory is RAM-backed (`is_ram_backed` in `src/hardening.rs`). On macOS only a tmpfs mount counts, so set `XDG_RUNTIME_DIR` to one.
- Before it saves, `murk edit` checks that the vault file has not changed on disk while the editor was open. If it has, murk saves nothing, so a `git pull` during the edit is not silently undone.

*Gaps:*

- The plaintext is on disk for as long as the editor runs, as [SECURITY.md](SECURITY.md) states.
- SIGKILL, a crash, an out-of-memory kill or power loss stops murk before the wipe.
- A process that leaves the editor's group (a daemon, or a hand-off to an already running app instance) can keep or rewrite the file.
- Editors can leave their own swap, backup and undo files.
- The overwrite cannot defeat journaling or copy-on-write file systems.

**Exposure of secrets in output, logs, arguments and environment (CWE-200, CWE-532, CWE-214).**

- Secret values are never taken from the command line. `murk add` and `murk rotate` read them from a prompt that does not echo, or from stdin (`resolve_value` in `src/commands/mod.rs`).
- The key reaches murk only through `MURK_KEY`, `MURK_KEY_FILE` or a key file.
- The commands that `murk exec`, `murk agent exec` and the MCP `murk_exec` tool run do not inherit `MURK_KEY` or `MURK_KEY_FILE`: `cmd_exec` either clears the environment or removes both variables, and `run_command` clears the environment.
- `git` and the editor that `murk edit` starts do not inherit `MURK_KEY` or `MURK_KEY_FILE` either. Both are removed by `strip_key_env` in `src/env.rs`, and murk starts every `git` process through `git_command` in `src/git.rs` (test `git_does_not_inherit_the_key`). The merge driver is not affected: git starts `murk merge-driver` with the user's own environment.
- Library modules must not print to stdout, and only `src/env.rs` reads the `MURK_KEY*` variables. Both rules are enforced by tests (`library_modules_do_not_print_to_stdout` and `murk_key_is_read_only_in_the_env_module` in `tests/invariants.rs`).
- `dbg!` is denied (`[lints.clippy]` in `Cargo.toml`).
- The `Debug` output of `MurkIdentity` (`src/crypto.rs`) and `DiffEntry` (`src/export.rs`) never prints key material or values.
- Under `MURK_STRICT`, `murk get`, `murk export` and `murk diff --show-values` refuse to write plaintext to stdout when stdout is a regular file (`strict_guard_plaintext_stdout` in `src/commands/secrets.rs`). `murk diff --json` prints values only with `--show-values`.
- The CLI turns off core dumps at startup on Unix (`disable_core_dumps` in `src/hardening.rs`, called from `run` in `src/main.rs`). On Linux it also marks itself non-dumpable, which closes `/proc/<pid>/environ` and `/proc/<pid>/mem` to other processes of the same user (`deny_same_user_inspection`, test `murk_process_is_not_readable_through_proc`).
- `murk agent exec` and the MCP `murk_exec` tool mask injected values in the child's output ([Output masking](#agent-feature-limits)).

*Gaps:*

- Other processes of the same user can see `MURK_KEY` in the environment of the shell that exported it, and, except on Linux, in murk's own environment.
- CodeQL's `rust/cleartext-logging` query is excluded repo-wide as a false positive for a local CLI (`.github/codeql/codeql-config.yml`), so CodeQL does not check this class.
- The invariant tests scan source text, not types. The type-aware lints in `lints/murk_lints` are run by hand and are not part of CI.
- The Python and Node bindings do not turn off core dumps or set the non-dumpable flag. The host process owns those settings.

**Memory safety (CWE-787, CWE-125, CWE-416).** murk is written in Rust. Non-test `unsafe` code is in five places:

- `src/hardening.rs`: `setrlimit` in `disable_core_dumps`, `prctl` in `deny_same_user_inspection`, `statfs` in `is_ram_backed`, and borrowing the stdout file descriptor in `stdout_is_regular_file`.
- `src/commands/signals.rs`: `sigaction`, `kill`, `getpgid`, `waitid`, `signal`, `pthread_sigmask`, `raise` and reading the sender from `siginfo`. The signal handler uses only atomics and `kill(2)`.
- `src/commands/editor.rs`: process-group and terminal control for `murk edit` (`setpgid`, `waitpid`, `kill`, `raise`, `isatty`, `getpgrp`, `tcgetpgrp`, `tcsetpgrp`, `pthread_sigmask`, and a `pre_exec` hook that makes only async-signal-safe calls).
- `src/mcp.rs`: `killpg` in `ExecChild::kill`, which sends SIGKILL to the process group of an MCP `murk_exec` child.
- `src/console/windows.rs` (Windows only): the console calls behind murk's terminal on Windows (`CreateFileW` of `CONIN$` and `CONOUT$`, `ReadConsoleW`, `WriteConsoleW`, `GetConsoleWindow`, `GetClassNameW`, `IsWindowVisible`, `ProcessIdToSessionId`, `GetProcessWindowStation`, `GetUserObjectInformationW`), each on a handle the module owns or the process's own window station, and a buffer or struct of the length it passes.

Each block has a comment that explains why it is sound. All other `unsafe` in `src/` is in tests (`std::env::set_var` and `remove_var`). The Python bindings (`src/python.rs`) and Node bindings (`node/src/`) have no hand-written `unsafe`. *Gaps:* there is no `forbid(unsafe_code)` or `deny(unsafe_code)` lint, so review is what stops new `unsafe` code. Dependencies contain their own `unsafe`. CI runs `cargo audit --deny unsound` on dependency changes (`.github/workflows/ci.yaml`).

**Parsing untrusted input (CWE-20, CWE-502).** Anyone with write access to the repository controls the `.murk` file, so murk treats it as untrusted input. Every loader goes through `vault::parse`:

- It refuses a file over 64 MiB.
- It deserializes the JSON into fixed types (a step that runs no code from the input).
- It checks every field against an allow-list (`src/validate.rs`): the version (an unknown major version is rejected), timestamps, secret names, recipients, group and grant names, base64 ciphertexts and GitHub fingerprints.

The decrypted meta blob gets the same checks, and `vault::write` applies them before it writes. Error messages escape control characters in the rejected value, so a hostile vault cannot put terminal escapes in murk's output.

Header free text is the vault name, repo URL, descriptions, examples, tags, recipient names and policy tags. The rules for it:

- On load, it may contain no control characters other than tab, CR and LF.
- Writes are stricter. Text that is new or changed in a write (a command argument, or a change through the bindings) must hold no control character other than tab, no bidi control, no zero-width space and no byte-order mark. Only descriptions may contain LF.
- A command-line argument that breaks the rule is refused with exit 2, and the message names the argument and never echoes the text. Any other write that would add such text fails and names the field.
- Text a vault already held in the same place is exempt, so an existing vault with such text still loads and stays writable.
- `murk verify` reports each such field as a finding. `info`, `circle`, `circle revoke`, `init`, `trust` and `diff` escape these characters when they print header text.
- `murk get` escapes control characters when stdout is a terminal. `murk diff --show-values` prints each value on one line with control characters escaped.

Malformed base64, JSON or age data in the meta blob gives an integrity error, not a panic (`resolve_meta_state` in `src/load.rs`).

The evidence:

- Six fuzz targets in `fuzz/fuzz_targets/` cover vault parsing, the three-way merge driver, `.env` parsing, recipient and identity parsing, and recovery phrases. CI runs them for 90 seconds per target on pull requests that change `src/`, `fuzz/` or the Cargo manifests, and for 300 seconds per target every night (`.github/workflows/fuzz.yaml`).
- Adversarial tests include `load_vault_not_json`, `load_vault_wrong_version` and `load_vault_huge_key_name` in `tests/adversarial.rs`.
- The property test `any_tamper_fails_the_load` is in `src/property_tests.rs`.
- The GitHub response body is capped at 1 MiB (`fetch_keys`).

*Gaps:* unknown JSON fields are ignored, not rejected. No fuzz target reaches the decryption and verification path (`decrypt_vault`), which needs a key.

**Cryptographic weaknesses (CWE-327, CWE-208).** murk uses no custom primitives ([Cryptographic properties](#cryptographic-properties)). It compares MACs in constant time (`constant_time_eq` in `verify_mac`, `src/mac.rs`). It refuses `ssh-rsa` recipients by default, because RSA support is a larger attack surface than ed25519 ([SECURITY.md](SECURITY.md)). *Gap:* legacy unkeyed `sha256:` and `sha256v2:` MACs are still accepted on load. They are flagged as legacy (`legacy_mac` in `resolve_meta_state`).

**Vulnerable and untrusted dependencies, and build integrity (CWE-1395, CWE-494, OWASP A06, A08).**

- `Cargo.lock` is committed, and release builds use `--locked`.
- `cargo deny` checks licenses, bans and sources on every pull request. It denies wildcard versions and unknown registries and git sources (`deny.toml`).
- On dependency changes and pushes, CI also checks RustSec advisories, with `cargo deny` and with `cargo audit --deny unmaintained --deny unsound` (`.github/workflows/ci.yaml`).
- A daily workflow opens fix pull requests for new advisories (`.github/workflows/advisories.yaml`). Dependabot proposes updates (`.github/dependabot.yml`).
- Actions are pinned to full commit SHAs.
- CodeQL scans Rust, Python, JavaScript/TypeScript and the workflows on pull requests, on pushes to `main` and weekly (`.github/workflows/codeql.yaml`). OpenSSF Scorecard runs on pushes to `main` and weekly (`.github/workflows/scorecard.yaml`).
- A CI job on `main` builds twice on Linux x86-64 and Windows x86-64 and checks that the output is reproducible (`reproducibility` in `.github/workflows/ci.yaml`).
- The GitHub release, the Homebrew tap update and the crates.io publish run only from a tag on a commit that reached `main` through a merged pull request, under a checked branch-protection baseline (`preflight` in `.github/workflows/release.yaml`). The npm and PyPI publish jobs (`node.yaml`, `python.yaml`) run on any `v*` tag push without it, and the npm job can also be started by hand from `main`. Release artifacts carry Sigstore provenance ([Supply chain](#supply-chain)).

*Gaps:*

- RUSTSEC-2026-0374 (unmaintained `basic-toml`, used only at compile time by age) is ignored, with the reason in `deny.toml`.
- The reproducibility job builds on Linux x86-64 and Windows x86-64 only. The release also ships macOS and ARM Linux binaries, and a build on another OS image or linker can differ ([VERIFYING.md](VERIFYING.md)).
- The npm native builds run in container images pinned by tag, not digest.
- crates.io has no attestation support of its own. From 0.13.0, the release workflow attests the exact `.crate` published to crates.io, checks it against the crates.io index checksum, and attaches it to the GitHub release. Crates for 0.12.0 and earlier have no attestation and can only be checked by rebuilding from the signed tag ([VERIFYING.md](VERIFYING.md)).
- The release workflow does not run the test suite again. It relies on CI having passed on `main`.

## Scope

murk is appropriate for dev teams and small organizations. It replaces sharing `.env` files over Slack, email, or shared documents, a meaningful improvement over that baseline.

murk is not designed for regulated environments handling PII, financial data, or healthcare data, where audit trails, key management infrastructure, and provable access controls are required.
