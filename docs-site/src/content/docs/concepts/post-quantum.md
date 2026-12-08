---
title: Post-quantum exposure
description: A murk vault made without --pq is encrypted to keys that a future quantum computer could break. What that means and what to do.
sidebar:
  order: 6
---

A murk vault made without `murk init --pq` is encrypted to keys that a future quantum computer could break. The age project says this about its own classic keys in its [post-quantum warning](https://age-encryption.org/pq-warning). murk uses age for all encryption, so the warning applies to every such vault.

## What is exposed

age encrypts each value in the vault to the keys of its recipients. A recipient key is one of these:

- an age key (`age1…`), which uses X25519
- an SSH key (`ssh-ed25519` or `ssh-rsa`), including the keys that `github:USERNAME` fetches
- a hardware or plugin key, such as a YubiKey

None of these keys is post-quantum. A quantum computer that is large enough could get the secret values from a vault without any of these keys.

## A copy made now stays exposed

An attacker does not need the quantum computer today. They can copy the vault now and decrypt it later. Every clone, fork, mirror, backup and old commit of the repository is such a copy.

A change to the vault does not protect a copy that already exists. That is true when you revoke a recipient, change keys, re-encrypt the vault or rewrite git history. The old copy keeps the old ciphertext, encrypted to the old keys.

So a secret that is still valid when such a computer exists is at risk. Re-encrypting the vault is not enough. Rotate long-lived secrets at their source (the database password, the API key) eventually, so that the old value stops working.

## SSH keys

SSH keys have no post-quantum path. An `ssh-ed25519` or `ssh-rsa` recipient stays exposed for as long as it is a recipient. This includes every key that `murk circle authorize github:USERNAME` adds.

## Signatures

Signatures are not exposed in the same way. To forge a vault signature, an attacker needs a working quantum computer at the time they forge it. A copy of the vault recorded today does not help them. murk's Ed25519 signatures are not post-quantum either: from the time such a computer exists, an attacker could forge them.

## Post-quantum vaults

age 0.13 adds post-quantum keys (`age1pq1…`). `murk init --pq` makes a new vault that uses only these keys. A vault made without `--pq` stays as it is, with the exposure this page describes.

### Signing keys after another member saves

In a post-quantum vault, a save lists only the signing keys that the saving machine confirmed itself, plus the saver's own key. After a save by a member who did not create the vault, another machine that has not yet recorded a member's signing key can refuse that member's next save, because no member it trusts vouches for the key. To accept that save, run `murk trust` on that machine and check the pair it shows.

## See your exposure

murk reads the age header of each ciphertext that the vault stores. It does not look at the recipient list alone. A ciphertext is post-quantum only if every recipient entry (stanza) in its header is a post-quantum type. murk ignores the one random "GREASE" entry that age adds to each file. An entry type that murk does not know, or a header that murk cannot read, counts as not post-quantum.

`murk verify` shows one line for each kind of ciphertext. It needs your key, as it does for its other checks:

```
note post-quantum  everyone: not post-quantum (X25519, ssh-ed25519)
note post-quantum  private values: 1 of 1 not post-quantum (X25519)
note post-quantum  agent grants: 1 of 1 not post-quantum (X25519)
```

`murk doctor` shows one line. It needs no key:

```
note post-quantum  this vault uses X25519 and SSH keys, which are not post-quantum. See https://murk.interrupted.sh/concepts/post-quantum/
```

These lines are information. They do not change the exit code of a command. `murk verify --signature-only` does not show them, because it checks the signature only.

## What to do now

- Find the secrets that would still be valuable in many years, for example a long-lived signing key or a root password. Plan to rotate them at their source.
- Prefer secrets that expire or that you can rotate easily.
- Keep the number of copies small. A private repository limits who has a copy. It does not remove the exposure for the copies that exist.

See the [threat model](/security/threat-model/#non-goals) for how this fits with the rest of murk's limits.
