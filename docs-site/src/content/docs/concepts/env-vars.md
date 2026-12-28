---
title: Environment variables
description: The environment variables murk reads and writes, and how they interact.
sidebar:
  order: 5
---

murk is configured almost entirely through environment variables, so it composes cleanly with direnv, CI, and subprocess wrapping without needing flags on every invocation. This page documents the variables the binary actually reads and writes. Run `murk <command> --help` for the equivalent CLI flags where one exists (`--vault` mirrors `MURK_VAULT`, for example).

## Identity and vault selection

| Variable | Description |
| --- | --- |
| `MURK_KEY` | Your raw age private key (`AGE-SECRET-KEY-1...`), inline. Convenient for scripts and CI, but the key sits in plaintext wherever this variable is set: an env file, a CI secret store, a process environment. Rejected if set to a hardware-plugin identity string (`AGE-PLUGIN-...`). Use `MURK_KEY_FILE` for those. A value that is not valid text is refused by name, never taken for unset. |
| `MURK_KEY_FILE` | Path to a file that holds your private key: a raw age key, an unencrypted OpenSSH private key, or an age plugin identity file (with a `# Recipient:` or `# public key:` header). murk refuses an encrypted SSH key, a symlink, and, on Unix, a file with any permission bit set for group or others. If murk can't read the file, it stops with an error. `murk init` writes this variable into `.env`. A value that is not valid text is refused by name, never taken for unset. |
| `MURK_RETIRING_KEY_FILE` | Path to your legacy key file for a vault that moved to post-quantum keys. murk uses it only to decrypt the vault's 3.x revisions: the first load of the move on a machine compares them with the 4.0 vault, and `murk salvage` and the merge driver read them with it. It is never the key a command runs as. `--retiring-key FILE` wins over it, and an empty value counts as unset. murk refuses a symlink and, on Unix, a file with any group or other permission bits. Under `MURK_STRICT` and `MURK_AGENT` its errors name the variable, not the path. Child processes (`murk exec`, the editor, git) never inherit it. A value that is not valid text is refused by name, never taken for unset. `murk agent check` counts it as the operator's key whenever it is set, without opening the file. |
| `MURK_VAULT` | Vault filename, defaulting to `.murk`. Equivalent to passing `--vault` on every command. |

murk takes your identity from `MURK_KEY` or `MURK_KEY_FILE` and from nothing else. It doesn't look in `~/.config/murk/keys`, it doesn't read `.env`, and it doesn't use the key of a sibling worktree. The vault path and the working directory don't change the result. Set one of the two variables, not both: murk refuses to run when both are non-empty rather than guess which key you meant. An empty value counts as unset. If murk can't read `MURK_KEY_FILE`, it stops with an error. With neither set, a command that needs a key stops with `no key configured: set MURK_KEY_FILE or MURK_KEY`.

murk checks a key file the same way every time: it refuses a symlink and, on Unix, a file with any permission bit set for group or others. Strict mode and agent context change nothing here. Every context needs an explicit key of its own.

`murk init` stores the key it generates at `~/.config/murk/keys/<vault-hash>`. `<vault-hash>` is the first 16 hex digits of the SHA-256 of the vault's absolute path. Only `murk init` and `murk agent check` use that name to look for a stored key. They never read the key.

`.env` is a write-only convenience. `murk init` puts a `MURK_KEY_FILE` reference in it. You load that reference yourself, in one of three ways:

- Run `source .env` in each shell.
- Load it with direnv. The `.envrc` that `murk env` writes has two lines: `dotenv_if_exists`, so direnv loads `.env` and with it the key reference, then `eval "$(murk export --vault .murk)"`. If your `.envrc` already has a `murk export` line, `murk env` changes nothing. If that file does not load `.env` before that line (a comment or `dotenv .env.local` does not count), `murk env` prints a hint to add `dotenv_if_exists` above the murk export line.
- Put `export MURK_KEY_FILE=...` in your shell profile. One key file serves every checkout and worktree of the repository, because it is the same identity.

murk never reads `.env` to find a key. (`murk doctor` and `murk init` read `.env` to check it for an inline `MURK_KEY`, and `murk import` imports from it.) Windows has no `source .env`. In the current terminal, set `$env:MURK_KEY_FILE = '<path>'`. For new terminals, run `setx MURK_KEY_FILE "<path>"` with the path in quotes. `setx` affects only terminals that you open afterward, so open a new one. You can also set `$env:MURK_KEY_FILE` in your PowerShell profile. `murk init` prints the key path when it saves the key. On Windows, the `no key configured` error and `murk init` name these two forms instead of `source .env`.

A fresh git worktree needs one step to load the key. Git doesn't copy the ignored `.env`, so the worktree has none. A worktree also puts the same committed vault at a different absolute path, so its `<vault-hash>` differs.

Run `murk init` in the worktree. It finds the key stored for the same vault in the original checkout, but it doesn't read that key and it doesn't generate a new one. It writes `.env` with a pointer to that key and then stops with `your key for this vault is stored, but it is not loaded` and exit status 1. Run `source .env`, or let direnv load it, and commands work. Copying `.env` from the main checkout works too.

Only checkouts that git itself records as part of the repository count. murk verifies that in both directions against git's own metadata. A copied vault in a directory that merely *claims* to be a worktree finds no stored key.

## Safety and agent context

:::caution[Experimental]
Strict mode (`MURK_STRICT`, and the strict mode that `MURK_AGENT` forces) is experimental. It is a short list of specific checks, listed below, not a guarantee that no plaintext touches disk.
:::

| Variable | Description |
| --- | --- |
| `MURK_STRICT` | Experimental. Any value except unset, empty, `0`, `false`, `no` and `off` turns it on, in any letter case. A typo turns it on too, and so does a value that isn't valid text. Strict mode runs the checks listed below the table. |
| `MURK_AGENT` | Marks the process as running on behalf of an AI agent. Forces strict mode unconditionally: there's no way to turn strict back off from inside an agent context, even by setting `MURK_STRICT=0`. Read like `MURK_STRICT`, so a value that isn't valid text turns it on. `murk agent exec` sets it (alongside `MURK_STRICT=1`) on its child process automatically. `murk mcp` refuses to run unless `MURK_AGENT` is set, and it also needs a grant key. `murk trust` of a 3.x vault refuses to run under it, except `murk trust --print-key`. |
| `MURK_SELF_SCOPE` | Read like `MURK_STRICT` (any value except unset, empty, `0`, `false`, `no` and `off`, and a value that isn't valid text). Holds *your own* key to the vault's agent allow-tag policy, as if you were an agent: `get`, `exec`/`agent exec`, and single-key `edit KEY` fail closed on a non-allowed key, `export` withholds forbidden keys, and bulk `edit` is refused. Implied automatically inside an agent context. A no-op on a vault with no policy set. See [Grants](/concepts/grants/). |
| `MURK_TRUSTED_SIGNERS` | Signers that this machine trusts to sign the vault, separated by commas or newlines. Use it on CI runners and other machines with no [trust pin](/concepts/recipients-signatures/#trusting-a-signer). Set it only from a CI secret or the real process environment, never from a file in the repository or a `.env` that an app's dotenv loader reads, because it decides which signers this machine trusts. A value that is set but names no signer (empty, blank, or only commas and newlines) is an error, because a missing CI secret arrives as an empty value. So is a value that isn't valid text. murk never takes either for unset: to rely on the pin alone, unset the variable. The entry forms and effects follow the table. |
| `MURK_EXPECTED_VAULT` | `<vault id>:<minimum generation>`, set from a protected CI variable. murk refuses a vault whose vault id is different, or whose save counter is below the minimum. The check applies to keyed loads, agent grant loads and each side of a merge, with or without a trust pin, and `murk trust` can't accept the refusal. A value that doesn't parse, a value with a third part, and a value that is set but empty are errors: unset the variable to turn the check off. `murk verify` prints the value for the vault it checked on stdout. `murk verify --signature-only` ignores the variable. See [CI/CD](/guides/cicd/#name-the-expected-vault-and-a-minimum-counter). |
| `MURK_NO_SIGNER_PIN` | Any value counts, including `0` and an empty string, so unset the variable to turn it off. murk doesn't create or write the local trust pin. A pin that already exists is still read, and every rule applies against it. A save still needs the pin's lock when a pin exists, so the variable doesn't help with a read-only pin directory. With no pin, trust comes only from `MURK_TRUSTED_SIGNERS`. That doesn't switch the trust check off: without `MURK_TRUSTED_SIGNERS`, every signed vault is refused, and rollback and stripped-signature detection are off. A machine with no home directory behaves the same way. |

Strict mode runs these checks:

- `murk edit` aborts before it starts the editor unless its scratch file is on a RAM-backed filesystem.
- `export`, `get` and `diff --show-values` refuse to run when stdout is a regular file.
- `murk init` prints no path and no `export` line for a key that is stored but not loaded, and it writes nothing.
- murk refuses a result that no key checked, such as `murk rotate --list` run without a key, and a `murk diff` revision it could only show with a warning, except an unsigned revision read with a key that cannot sign while `MURK_TRUSTED_SIGNERS` is unset.

Strict mode does not stop a process from writing values elsewhere.

For a 3.x vault, a `MURK_TRUSTED_SIGNERS` entry takes one of two forms:

- An age signer is `age1...:<verifying key>`: the recipient, a colon, and the base64 Ed25519 verifying key.
- An `ssh-ed25519` signer is its public key line.

For a post-quantum vault, each entry is a pair entry, `pq SHA256:<recipient> SHA256:<signer>`: the fingerprints of the member's recipient key and signing key.

`murk trust --print-key` prints the entry for your own key, in the form of the vault it runs in. Any other entry is an error, including a bare `age1...` key without its verifying key and a 3.x entry for a post-quantum vault. When the variable is set:

- It replaces the pin's trusted set. An age signer's signature has to verify under the verifying key given in its entry.
- It makes an unsigned vault an error, even for a key that can't sign.
- Agent grant keys listed in it still never count.
- murk doesn't write the trust it gives into the pin, so the variable never widens what the machine trusts once it is gone.

## Also honored

A few standard variables shape specific commands, without being murk-specific configuration:

| Variable | Description |
| --- | --- |
| `CI` | Any value except unset, empty, `0`, `false`, `no` and `off` counts as CI, in any letter case, so a value a CI system sets of its own, such as `on`, counts too. A value that isn't valid text counts as CI. murk reads it only for post-quantum vaults. Under CI, `murk trust` of a vault that moved to post-quantum keys, and its recovery from a recorded move, refuse to take what only a person at a terminal outside CI may accept, such as a group or private value never compared with its 3.x revision. This holds even with a terminal attached, and the review names no way to accept it and leaves out the advice it gives outside CI. It changes nothing else, and it never turns on strict mode. |
| `EDITOR`, `VISUAL` | `murk edit` opens this editor for interactive edits, checking `EDITOR` then `VISUAL`, falling back to `vi` if neither is set. On Unix the value runs through `sh`, as git does, so it can carry arguments (`code --wait`). The editor doesn't inherit `MURK_KEY` or `MURK_KEY_FILE`. |
| `XDG_RUNTIME_DIR` | Where `murk edit` puts its scratch file when the directory exists. It is usually a tmpfs, so the plaintext stays off persistent storage. Otherwise murk uses `/dev/shm` on Unix when it is RAM-backed, and then the system temporary directory (`$TMPDIR`, or `/tmp`). murk warns when the scratch file is not on a RAM-backed filesystem. |
| `HOME` (`USERPROFILE` when `HOME` is unset) | Base for murk's state under `~/.config/murk`: `keys`, `agent-keys` and `signer-pins` (the trust pins). murk does not use `XDG_CONFIG_HOME`. An empty or relative value counts as no home directory, because it would resolve inside the working directory, often a checkout: murk warns, keeps no trust pin and reads no stored key. |

## Variable names a vault may not set

`murk export` (shell and `--json`), `murk exec` and `murk agent exec` put the vault's key names into an environment. Whoever last wrote the vault chooses those names, so murk refuses to set a variable that changes how a program, its loader or its shell runs, or how murk itself behaves. A vault can't hand its writer control of `PATH` or your trusted signers that way. The command stops and names the keys. Review who added them (`murk diff`, `git log -p`), then pass `--allow-reserved` if you mean it.

Names are matched case-insensitively. The reserved set is:

- **Prefixes:** `LD_`, `DYLD_`, `GIT_`, `BASH_FUNC_`, `NPM_CONFIG_`, `MURK_`, the interpreter and build-tool families `PYTHON`, `PERL`, `RUBY`, `JAVA_`, `_JAVA_`, `JDK_`, `DOTNET_`, `CARGO_`, `RUSTC`, `SSL_`, `PIP_`, `GEM_`, `BUNDLE_`, `LUA_`, and `XDG_` and `DIRENV_`. These catch names such as `PYTHONPATH`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`, `SSL_CERT_FILE`, `CARGO_HOME`, `LUA_INIT`, `XDG_RUNTIME_DIR` and `DIRENV_CONFIG`.
- **Suffix:** `_PROXY` (`HTTPS_PROXY`, `ALL_PROXY` and the like). A proxy the vault writer chose would route the child's traffic, and the secrets in its environment, through their host.
- **Search paths and interpreter hooks:** `PATH`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `NODE_REPL_EXTERNAL_MODULE`, `CLASSPATH`, `GCONV_PATH`, `GLIBC_TUNABLES`, `OPENSSL_CONF`, `OPENSSL_ENGINES`, `RUSTFLAGS`, `RUSTDOCFLAGS`, `GOFLAGS`, `MAVEN_OPTS`, `GRADLE_OPTS`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `IRBRC`, `GEMRC`, `PHPRC`, `PHP_INI_SCAN_DIR`.
- **Build tools and Erlang:** `CC`, `CXX`, `CPP`, `LD`, `AR`, `CFLAGS`, `CXXFLAGS`, `CPPFLAGS`, `LDFLAGS`, `MAKEFILES`, `MAKEFLAGS`, `GNUMAKEFLAGS`, `ERL_AFLAGS`, `ERL_FLAGS`, `ERL_ZFLAGS`, `ERL_LIBS`, `ELIXIR_ERL_OPTIONS`. make reads every file in `MAKEFILES`, a compiler flag such as `-fplugin=` loads code, and `-eval` in an Erlang flag runs code.
- **Shell start-up and prompt hooks:** `BASH_ENV`, `ENV`, `ZDOTDIR`, `SHELLOPTS`, `BASHOPTS`, `IFS`, `SHELL`, `PS0` to `PS4`, `PROMPT_COMMAND`, `CDPATH`, `PROMPT`, `PROMPT2` to `PROMPT4`, `RPROMPT`, `RPROMPT2`, `RPS1`, `RPS2`, `SPROMPT`, `TIMEFMT`, `WATCHFMT`, `MAILPATH`, `NULLCMD`, `READNULLCMD`, `FPATH`, `MODULE_PATH`, `INPUTRC`, `FISH_FUNCTION_PATH`, `FISH_COMPLETE_PATH`, `FISH_USER_PATHS`. zsh runs `$(...)` in a prompt when `PROMPT_SUBST` is on, which many prompt themes set, and bash runs it in a `MAILPATH` message.
- **Package sources, toolchain downloads and interpreters:** `GOPROXY`, `GOSUMDB`, `GONOSUMDB`, `GOINSECURE`, `GOTOOLCHAIN`, `GOENV`, `GOVCS`, `UV_INDEX`, `UV_INDEX_URL`, `UV_DEFAULT_INDEX`, `UV_EXTRA_INDEX_URL`, `UV_FIND_LINKS`, `UV_INSECURE_HOST`, `UV_CONFIG_FILE`, `UV_PYTHON_INSTALL_MIRROR`, `UV_PYPY_INSTALL_MIRROR`, `UV_GRAALPY_INSTALL_MIRROR`, `UV_PYODIDE_INSTALL_MIRROR`, `UV_PYTHON_DOWNLOADS_JSON_URL`, `UV_ASTRAL_MIRROR_URL`, `UV_DOWNLOAD_URL`, `UV_INSTALLER_GITHUB_BASE_URL`, `UV_INSTALLER_GHE_BASE_URL`, `UV_PYTHON`, `UV_PYTHON_DOWNLOADS`, `UV_PYTHON_PREFERENCE`, `UV_PYTHON_SEARCH_PATH`, `UV_PYTHON_INSTALL_DIR`, `UV_PYTHON_CACHE_DIR`, `UV_TOOL_DIR`, `UV_ENV_FILE`, `YARN_YARN_PATH`, `YARN_RC_FILENAME`, `YARN_NPM_REGISTRY_SERVER`, `YARN_REGISTRY`, `COREPACK_NPM_REGISTRY`, `HOMEBREW_API_DOMAIN`, `HOMEBREW_BOTTLE_DOMAIN`, `HOMEBREW_ARTIFACT_DOMAIN`, `HOMEBREW_BREW_GIT_REMOTE`, `HOMEBREW_CORE_GIT_REMOTE`. `UV_PYTHON` names the interpreter uv runs.
- **Tool configuration and the commands tools run:** `HOME`, `EDITOR`, `VISUAL`, `PAGER`, `MANPAGER`, `LESSOPEN`, `LESSCLOSE`, `BROWSER`, `SSH_ASKPASS`, `SUDO_ASKPASS`, `SUDO_EDITOR`, `SYSTEMD_EDITOR`, `KUBECONFIG`, `KUBE_EDITOR`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `DOCKER_CERT_PATH`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CA_BUNDLE`, `GNUPGHOME`, `SSH_AUTH_SOCK`, `CURL_HOME`, `WGETRC`. A kubeconfig or AWS config in the repo can name a command to run for credentials.
- **Scratch files, history and system lookup paths:** `TMPDIR`, `TMP`, `TEMP`, `TMPPREFIX`, `HISTFILE`, `NLSPATH`, `LOCPATH`, `HOSTALIASES`, `TERMINFO`, `TERMINFO_DIRS`.
- **Windows profile, shell and system names:** `USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`, `APPDATA`, `LOCALAPPDATA`, `PATHEXT`, `COMSPEC`, `SYSTEMROOT`, `SYSTEMDRIVE`, `WINDIR`, `PSMODULEPATH`. murk reads `USERPROFILE` when `HOME` is not set, so a vault-chosen value would move a nested murk's keys and signer pins.

Ordinary secrets that share a stem are not reserved: `NODE_ENV`, `MAIL_PASSWORD`, `DOCKER_PASSWORD`, `SSH_PRIVATE_KEY`, `GOOGLE_API_KEY`, `YARN_NPM_AUTH_TOKEN` and `HOMEBREW_GITHUB_API_TOKEN` load without `--allow-reserved`. `NODE_`, `MAIL`, `DOCKER_`, `SSH_`, `GO`, `UV_`, `YARN_` and `HOMEBREW_` are not prefixes.

The MCP server's `murk_exec` tool always refuses these names, with no override. `murk add`, `murk import` and `murk generate` warn when a key has one of these names.

## Where these come together

[How murk works](/concepts/how-it-works/) covers the identity and layering model these variables configure. [Grants](/concepts/grants/) shows `MURK_AGENT` and a grant key in a real invocation. [Hardware-backed keys](/guides/hardware-keys/) covers pointing `MURK_KEY_FILE` at a plugin identity. [direnv integration](/guides/direnv/) covers how the key reaches murk under direnv. For a terse, generated table of every variable, see the [environment variables reference](/reference/env/).
