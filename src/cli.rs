// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! CLI command model: the clap `Parser`/`Subcommand` types.
//!
//! Defined in the library (not `main.rs`) so both the `murk` binary and the
//! `doc-gen` tool build the exact same command tree from `Cli::command()`.

use clap::{Parser, Subcommand};

/// Value parser for text a command writes into the vault header
/// ([`crate::new_text`]). Its error names the argument, never echoes the
/// value: the value is the very text that could drive the terminal.
#[derive(Clone, Copy)]
pub struct NewText {
    /// Allow newlines (descriptions).
    pub multiline: bool,
}

impl NewText {
    pub const LINE: NewText = NewText { multiline: false };
    pub const BLOCK: NewText = NewText { multiline: true };
}

impl clap::builder::TypedValueParser for NewText {
    type Value = String;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        use clap::error::ErrorKind;
        let name = arg.map_or_else(|| "value".to_string(), ToString::to_string);
        let Some(text) = value.to_str() else {
            return Err(clap::Error::raw(
                ErrorKind::InvalidUtf8,
                format!("{name} is not valid UTF-8\n"),
            )
            .with_cmd(cmd));
        };
        crate::new_text(text, self.multiline)
            .map(|()| text.to_string())
            .map_err(|why| {
                clap::Error::raw(ErrorKind::InvalidValue, format!("{name} {why}\n")).with_cmd(cmd)
            })
    }
}

/// Encrypted secrets manager for developers.
#[derive(Parser)]
#[command(name = "murk", version, about)]
pub struct Cli {
    /// The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which
    /// the first load of the move on a machine compares with the 4.0 vault
    #[arg(long, global = true, value_name = "FILE")]
    pub retiring_key: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    // Setup & recovery
    /// Initialize a vault or reuse its existing key
    Init {
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
        /// When another vault in this directory already has a key stored on
        /// this machine, use the key that MURK_KEY or MURK_KEY_FILE names for
        /// this vault, without asking. With neither set, stop instead of
        /// making a new key
        #[arg(long, conflicts_with = "separate_key")]
        reuse_key: bool,
        /// Make a new key for this vault, without asking, also when MURK_KEY
        /// or MURK_KEY_FILE names a key. A key already stored for this vault
        /// on this machine is kept: init makes no second one
        #[arg(long)]
        separate_key: bool,
        /// Make or reuse a post-quantum key, and in a directory with no
        /// vault make a post-quantum vault (format 4.0). Prints the key
        /// bundle a member authorizes you with
        #[arg(long, conflicts_with_all = ["reuse_key", "separate_key"])]
        pq: bool,
        /// With --pq: give the post-quantum vault at --vault, a copy that
        /// carries the id of a vault this machine already knows, its own new
        /// id, after a review at the terminal. Its values are carried; other
        /// members' private values and every agent grant are not
        #[arg(long, requires = "pq")]
        from_copy: bool,
        /// With --from-copy: keep a key this machine recorded as removed
        /// from the old vault in the new vault (repeatable). Give the full
        /// recipient fingerprint (SHA256:…) or public key, not a name
        #[arg(long = "re-add", requires = "from_copy")]
        re_add: Vec<String>,
        /// With --from-copy: refused, as the copy needs a review at the
        /// terminal
        #[arg(long, requires = "from_copy")]
        yes: bool,
    },

    /// Write a .envrc for direnv integration
    ///
    /// Creates `.envrc` in the current directory with a `dotenv_if_exists`
    /// line, which loads the `MURK_KEY_FILE` pointer from `.env`, and a line
    /// that runs `murk export`. If `.envrc` already exists, murk appends what
    /// it lacks. If it already has a `murk export` line, murk changes nothing.
    /// Run `direnv allow` afterward.
    Env {
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Print the key encoded by a BIP39 recovery phrase (saves nothing)
    Restore {
        /// Vault filename, for the restored-identity recipient check
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Print the BIP39 recovery phrase for your age key
    ///
    /// murk uses the key from `MURK_KEY` or `MURK_KEY_FILE`, and no other. SSH
    /// keys and plugin identities have no recovery phrase.
    Recover,

    // Secrets
    /// Add or update a secret
    ///
    /// On a terminal, murk asks for the value with a hidden prompt. When stdin
    /// is piped, murk reads all of it as the value and drops one trailing
    /// newline.
    Add {
        /// Name of the secret
        key: String,
        /// Description of the secret
        #[arg(long, value_parser = NewText::BLOCK)]
        desc: Option<String>,
        /// Example value
        #[arg(long, value_parser = NewText::LINE)]
        example: Option<String>,
        /// Who can read the secret: `everyone`, `me` (a private value for you
        /// only) or a group name (experimental). Omit it to keep an existing
        /// secret's tier. A new secret is shared with everyone
        #[arg(long)]
        group: Option<String>,
        /// Deprecated alias for `--group me`
        #[arg(long, hide = true)]
        scoped: bool,
        /// Tag for grouping (repeatable)
        #[arg(long, value_parser = NewText::LINE)]
        tag: Vec<String>,
        /// Post-quantum vaults: state that this value was rotated at its source, which clears the key's `revoked_at` mark (a plain write keeps it)
        #[arg(long, conflicts_with = "salvaged_from")]
        rotated: bool,
        /// Post-quantum vaults: add a value again that `murk salvage` marked
        /// owed rotation in this commit (the full commit id it printed). The
        /// entry keeps its `revoked_at` mark. Needs --group with the value's
        /// audience in that commit
        #[arg(long, value_name = "COMMIT", requires = "group")]
        salvaged_from: Option<String>,
        /// With --salvaged-from: the signer's pair you checked out of band
        #[arg(long, num_args = 2, value_names = ["RECIPIENT_FP", "SIGNER_FP"], requires = "salvaged_from", conflicts_with_all = ["bundle", "unattributed"])]
        pair: Option<Vec<String>>,
        /// With --salvaged-from: the signer's key bundle from a file, compared at the terminal (not `-`: the value is read from stdin)
        #[arg(
            long,
            value_name = "FILE",
            requires = "salvaged_from",
            conflicts_with = "unattributed"
        )]
        bundle: Option<String>,
        /// With --salvaged-from: check only the revision's integrity, not its signer
        #[arg(long, requires = "salvaged_from")]
        unattributed: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Generate a random secret and store it
    Generate {
        /// Name of the secret
        key: String,
        /// Length in bytes
        #[arg(long, default_value = "32")]
        length: usize,
        /// Encode the value as hex instead of URL-safe base64
        #[arg(long)]
        hex: bool,
        /// Description of the secret
        #[arg(long, value_parser = NewText::BLOCK)]
        desc: Option<String>,
        /// Example value
        #[arg(long, value_parser = NewText::LINE)]
        example: Option<String>,
        /// Who can read the secret: `everyone`, `me` (a private value for you
        /// only) or a group name (experimental). Omit it to keep an existing
        /// secret's tier. A new secret is shared with everyone
        #[arg(long)]
        group: Option<String>,
        /// Tag for grouping (repeatable)
        #[arg(long, value_parser = NewText::LINE)]
        tag: Vec<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Rotate secrets with new values
    ///
    /// New values come from a hidden prompt on a terminal, or from piped
    /// stdin. With a KEY, murk reads all of stdin as the value. With `--all`,
    /// it reads one line per secret, in name order. `--generate` and
    /// `--values-from` supply values another way. murk refuses `--generate`
    /// with `--all`.
    Rotate {
        /// Secret to rotate. Omit it when you use `--all`
        key: Option<String>,
        /// Rotate all secrets in the vault
        #[arg(long)]
        all: bool,
        /// Generate random values instead of prompting (refused with `--all`)
        #[arg(long)]
        generate: bool,
        /// Length in bytes for generated values
        #[arg(long, default_value = "32")]
        length: usize,
        /// Encode generated values as hex instead of URL-safe base64
        #[arg(long)]
        hex: bool,
        /// Read new values from a dotenv file of KEY=value lines (`-` for stdin), matched by secret name
        #[arg(long, value_name = "FILE", conflicts_with_all = ["generate", "list"])]
        values_from: Option<String>,
        /// List the secrets that need rotation instead of rotating (exits 1 if any do)
        #[arg(long, conflicts_with_all = ["key", "all", "generate", "hex"])]
        list: bool,
        /// Print the listing as a JSON object with `verified` and `issues`. Rotation findings alone do not make this form fail
        #[arg(long, requires = "list", conflicts_with_all = ["key", "all", "generate", "hex"])]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Remove a secret
    Rm {
        /// Name of the secret
        key: String,
        /// Remove only the value held by this group, which must have no member who is a recipient
        #[arg(long, value_name = "GROUP")]
        group: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Get a single decrypted value
    Get {
        /// Name of the secret
        key: String,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Edit secrets in $EDITOR (experimental)
    Edit {
        /// Edit one secret. Omit it to edit all
        key: Option<String>,
        /// Deprecated alias for `--group me`. Edits your private values instead of shared secrets
        #[arg(long)]
        scoped: bool,
        /// Edit this group's values instead of shared secrets. `me` means your private values. A group name is experimental
        #[arg(long)]
        group: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// List all secret names
    Ls {
        /// Filter by tag (repeatable)
        #[arg(long)]
        tag: Vec<String>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Export all secrets as shell export statements
    Export {
        /// Filter by tag (repeatable)
        #[arg(long)]
        tag: Vec<String>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)
        #[arg(long)]
        allow_reserved: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Import secrets from a .env file
    Import {
        /// Path to the .env file to import
        #[arg(default_value = ".env")]
        file: String,
        /// Overwrite existing secrets. Without it, import stops if any secret already exists
        #[arg(long)]
        force: bool,
        /// Who can read the imported secrets: `everyone`, `me` (private values
        /// for you only) or a group name (experimental). Omit it to keep each
        /// existing secret's tier. New secrets are shared with everyone
        #[arg(long)]
        group: Option<String>,
        /// Example value applied to every imported secret
        #[arg(long, value_parser = NewText::LINE)]
        example: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    // Metadata & inspection
    /// Set a secret's description, example, tags and rotation or expiry policy
    ///
    /// Each call replaces the description. It also replaces the example:
    /// omitting `--example` clears it. `--tag` replaces the tags only when
    /// given. `--rotate-every` and `--expires` change only when given. In a
    /// 3.x vault, if none of the key's new tags is one the agent policy
    /// allows, the key leaves every grant.
    Describe {
        /// Name of the secret
        key: String,
        /// Description text (replaces the current one)
        #[arg(value_parser = NewText::BLOCK)]
        description: String,
        /// Example value. Omitting it clears the current example
        #[arg(long, value_parser = NewText::LINE)]
        example: Option<String>,
        /// Tag for grouping (repeatable, replaces existing tags)
        #[arg(long, value_parser = NewText::LINE)]
        tag: Vec<String>,
        /// Rotation interval, e.g. `90d` or `90` (days). `never` clears it
        #[arg(long, value_name = "DAYS")]
        rotate_every: Option<String>,
        /// Hard expiry date, e.g. `2026-09-01`. `never` clears it
        #[arg(long, value_name = "DATE")]
        expires: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Show public schema and key info
    Info {
        /// Filter by tag (repeatable)
        #[arg(long)]
        tag: Vec<String>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Export schema-only vault with no secrets or recipients
    Skeleton {
        /// New output file. murk refuses a path that already exists. Without this option, murk prints to stdout
        #[arg(long, short)]
        output: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    // Run
    /// Run a command with secrets injected as environment variables
    #[command(trailing_var_arg = true)]
    Exec {
        /// Inject only these secrets (repeatable)
        #[arg(long)]
        only: Vec<String>,
        /// Filter by tag (repeatable)
        #[arg(long)]
        tag: Vec<String>,
        /// Start the command with only the injected secrets plus PATH, HOME and TERM on Unix
        ///
        /// On Windows, murk keeps PATH and a fixed set of system variables.
        #[arg(long)]
        clean_env: bool,
        /// Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)
        #[arg(long)]
        allow_reserved: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
        /// Command and arguments to run
        ///
        /// Put murk options such as `--only` before the command. murk passes
        /// everything after the command name to the command, so
        /// `murk exec echo hi --only FOO` runs `echo hi --only FOO` and injects
        /// every secret.
        #[arg(required = true)]
        command: Vec<String>,
    },

    // Agents
    /// Give AI agents scoped, time-limited access to secrets (experimental)
    Agent {
        #[command(subcommand)]
        sub: AgentCommand,
    },

    /// Run an MCP (Model Context Protocol) stdio server for AI agents (experimental)
    Mcp {
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
        /// Enable the murk_exec tool, which runs commands with the grant's
        /// secrets injected
        ///
        /// Off by default. The tool runs arbitrary commands as this user. The
        /// injected secrets are limited to the grant, but the command itself is
        /// not sandboxed.
        #[arg(long = "allow-exec")]
        allow_exec: bool,
    },

    /// Manage the agent access policy (experimental)
    Policy {
        #[command(subcommand)]
        sub: PolicyCommand,
    },

    // Recipients & groups
    /// Manage recipients
    ///
    /// With no subcommand, lists the vault's recipients. For a 3.x vault, the text list groups GitHub names regardless of case.
    #[command(alias = "recipients")]
    Circle {
        #[command(subcommand)]
        sub: Option<CircleCommand>,
        /// Output the recipient list as JSON
        #[arg(long)]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    // Hidden: `murk authorize` exists for old scripts. Use `murk circle authorize`.
    /// Add a recipient to the vault
    #[command(hide = true)]
    Authorize {
        /// Public key (age1...), ssh:path, ssh: (default ~/.ssh/id_ed25519.pub), or github:username (experimental)
        pubkey: String,
        /// Display name for this recipient
        #[arg(long, value_parser = NewText::LINE)]
        name: Option<String>,
        /// Accept changed GitHub keys. Without it, authorize stops when a user's keys differ from the pinned set
        #[arg(long)]
        force: bool,
        /// Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519
        #[arg(long)]
        allow_ssh_rsa: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    // Hidden: `murk revoke` exists for old scripts. Use `murk circle revoke`.
    /// Remove a recipient from the vault
    #[command(hide = true)]
    Revoke {
        /// Recipient pubkey, display name, or github:username
        recipient: String,
        /// Rotate the secrets they had access to in the same session
        #[arg(long)]
        rotate: bool,
        /// With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)
        #[arg(long, value_name = "FILE", requires = "rotate")]
        values_from: Option<String>,
        /// Revoke every key of a multi-key GitHub user without confirmation
        #[arg(long)]
        force: bool,
        /// Revoke even if a group that holds values is left with no member who is a recipient
        #[arg(long)]
        allow_orphan: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Manage recipient groups (experimental)
    Group {
        #[command(subcommand)]
        sub: GroupCommand,
    },

    /// Post-quantum vaults: show the values of a revision from before a revoke, which this machine refuses to load
    ///
    /// Reads the vault at REV with your own key only, after a review at the
    /// terminal, and writes nothing. Attributes the revision's signer only
    /// through a pair verified on this machine, --pair or --bundle, or shows
    /// it as UNKNOWN with --unattributed. Prints the `murk add --salvaged-from`
    /// command for each value that owes a rotation
    Salvage {
        /// The git revision that holds the vault to read
        rev: String,
        /// Output JSON on stdout; the review stays on the terminal
        #[arg(long)]
        json: bool,
        /// The signer's pair you checked out of band
        #[arg(long, num_args = 2, value_names = ["RECIPIENT_FP", "SIGNER_FP"], conflicts_with_all = ["bundle", "unattributed"])]
        pair: Option<Vec<String>>,
        /// The signer's key bundle from a file (`-` for stdin), compared at the terminal
        #[arg(long, value_name = "FILE", conflicts_with = "unattributed")]
        bundle: Option<String>,
        /// Check only the revision's integrity, not who signed it: every value is marked owed rotation
        #[arg(long)]
        unattributed: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    // Checks
    /// Verify vault integrity without exporting secrets
    Verify {
        /// Check only the vault signature, with no key
        ///
        /// Accepts the vault only when a signer in MURK_TRUSTED_SIGNERS signed
        /// this vault's content. The signature covers every field except
        /// itself, so a text merge of two changed vaults fails this check: use
        /// it as a pull-request check in CI with no secret. It covers the
        /// parsed content, not the file's bytes: a reformatted file still
        /// passes. murk reads no key, no trust pin and no sidecar, and
        /// decrypts nothing. So it does not check the MAC over the values,
        /// grant expiry, the vault id, rollback against earlier saves, removed
        /// keys, revoked agent grants, group membership changes or the last
        /// commit's signature, and it ignores MURK_EXPECTED_VAULT. `murk
        /// verify` with a key checks those
        #[arg(long)]
        signature_only: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Review who signed the vault and what changed, then trust it on this machine
    ///
    /// Needed once per vault on a new clone, whenever a teammate's first
    /// signed write arrives, and whenever murk refuses a vault (an unfamiliar
    /// signer, an unsigned or rolled-back vault). Shows the signer's key and
    /// signing-key fingerprint, the recipient changes since this machine last
    /// trusted the vault, and asks before recording it. An unsigned vault is
    /// signed with your key. For a 3.x vault, refused under MURK_AGENT,
    /// except --print-key: a person runs it in a shell without MURK_AGENT.
    Trust {
        /// Accept without asking, for scripts. Review the vault first
        #[arg(long)]
        yes: bool,
        /// Print your own trusted-signer entry (for MURK_TRUSTED_SIGNERS), in
        /// the form of the vault: in a 3.x vault also the signing-key
        /// fingerprint (for teammates to confirm). Then exit
        #[arg(long, conflicts_with = "yes")]
        print_key: bool,
        /// Trust a key this machine recorded as removed from the vault, or
        /// holds as a revoked agent grant, again. In 4.0, give the full
        /// recipient fingerprint (SHA256:…) or public key. In recovery, give
        /// the full fingerprint, or the legacy key this machine's move record
        /// maps. A 3.x vault also accepts a name: GitHub display names ignore
        /// case, and if the name matches more than one recorded removal or
        /// revoked grant key, use a public key. Repeat for each key. A vault
        /// signed by or listing a removed key, or holding a revoked grant, is
        /// never trusted without it
        #[arg(long = "re-add", value_name = "KEY", conflicts_with = "print_key")]
        re_add: Vec<String>,
        /// Another vault file in this checkout with the same vault id. murk
        /// cannot tell two files with one vault id apart, and refuses such a
        /// vault. Review both files, then name the other file here: this
        /// machine trusts the vault at --vault and refuses the other path
        /// from then on
        #[arg(long, value_name = "PATH", conflicts_with = "print_key")]
        shares_identity_with: Option<String>,
        /// Post-quantum vaults: clear the verified flag of the pair this
        /// machine records for this recipient fingerprint, after a comparison
        /// at a terminal. Takes no other flag
        #[arg(long, value_name = "RECIPIENT_FP")]
        unverify: Option<String>,
        /// Post-quantum vaults: forget what this machine recorded for this
        /// branch (its mark, and the groups, epochs, members and value record
        /// kept at the mark), to make room in a trust file that grew too
        /// large. Asks at a terminal first; never under --yes, in agent
        /// context or under MURK_STRICT. The checked-out branch is refused.
        /// Takes no other flag but --vault
        #[arg(
            long,
            value_name = "BRANCH",
            conflicts_with_all = ["print_key", "re_add", "shares_identity_with", "unverify"]
        )]
        forget_branch: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Check the surrounding repo for hygiene issues
    Doctor {
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Scan files for leaked secret values
    Scan {
        /// Files or directories to scan (defaults to current directory)
        paths: Vec<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    // Git integration
    /// Show secret and access changes vs a git ref (experimental)
    ///
    /// Lists recipients, signer, signing keys, policy, grants and group members
    /// that changed, then the secrets. The vault at the ref is verified first.
    /// murk never shows a revision that this machine's trust pin refuses.
    ///
    /// In a post-quantum vault, a revision that lists or was signed by a key this
    /// machine counts as removed (the review after pulling a revoke: `murk diff
    /// ORIG_HEAD`) is shown by its header alone: its recipients with the removed key
    /// named, the schema and the value slots that changed, with how its signer is
    /// attributed. murk opens nothing of it, neither its meta nor any value. With
    /// `--json` the view carries `"trusted": false` and `"attribution"`. To read the
    /// values of such a revision, use `murk salvage`.
    Diff {
        /// Git ref to compare against
        #[arg(default_value = "HEAD")]
        git_ref: String,
        /// Show actual values (not just secret names)
        #[arg(long)]
        show_values: bool,
        /// Output JSON: {"secrets": [...], "changes": [...]} (values only with --show-values)
        #[arg(long)]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Configure git to use murk's merge driver for vault files named `*.murk` or `.murk.*` (experimental)
    ///
    /// Adds `*.murk merge=murk` and `.murk.* merge=murk` to the `.gitattributes`
    /// at the root of the working tree, and sets `merge.murk.*` in git config.
    /// Changes nothing when git config already sets a `merge.murk.driver` that
    /// murk did not write, or when the git attributes already give vault files
    /// another `merge` attribute.
    ///
    /// The driver merges three sides that murk reads as vaults. It merges a file
    /// that cannot be a vault as text. When a side is or could be a vault but
    /// murk cannot read every side, the driver exits 1 and writes both sides into
    /// the file between conflict markers. Valid JSON could be a vault only when it
    /// has a top-level `recipients`, `secrets`, `meta`, `vault_name` or `vault_id`
    /// key. Other text could be a vault when it starts with `{` or uses one of
    /// these names as a JSON key.
    #[command(name = "setup-merge-driver")]
    SetupMergeDriver,

    /// Git merge driver for .murk vault files (called by git, experimental)
    #[command(name = "merge-driver", hide = true)]
    MergeDriver {
        /// Path to base version (%O)
        base: String,
        /// Path to ours version (%A). murk writes the result here
        ours: String,
        /// Path to theirs version (%B)
        theirs: String,
        /// The vault's path in the work tree (%P), whose trust pin both sides are checked against
        path: Option<String>,
    },

    // Shell
    /// Generate or install shell completions
    Completion {
        #[command(subcommand)]
        action: CompletionAction,
    },
}

#[derive(Subcommand)]
pub enum CompletionAction {
    /// Print completions to stdout
    Generate {
        /// Shell to generate completions for
        shell: clap_complete::Shell,
    },
    /// Install completions under your home directory
    ///
    /// Writes `~/.zfunc/_murk` for zsh,
    /// `~/.local/share/bash-completion/completions/murk` for bash,
    /// `~/.config/fish/completions/murk.fish` for fish,
    /// `~/.config/elvish/lib/murk.elv` for elvish and
    /// `~/.config/powershell/_murk.ps1` for PowerShell. It replaces a file that
    /// is already there and needs HOME. For zsh and bash, murk then prints the
    /// lines to add to your shell startup file.
    Install {
        /// Shell to install completions for
        shell: clap_complete::Shell,
    },
}

#[derive(Subcommand)]
pub enum AgentCommand {
    /// Emit schema-only context safe to paste into an AI agent prompt (experimental)
    Plan {
        /// Filter by tag (repeatable)
        #[arg(long)]
        tag: Vec<String>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// New output file. murk refuses a path that already exists. Without this option, murk prints to stdout
        #[arg(long, short)]
        output: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Run a command with strict agent-safe defaults (experimental)
    ///
    /// On Unix the command keeps only PATH, HOME and TERM from the inherited
    /// environment. On Windows it keeps PATH and a fixed set of system
    /// variables. murk strips MURK_KEY, requires `--only` and masks the
    /// injected values in the output.
    #[command(trailing_var_arg = true)]
    Exec {
        /// Inject only these secrets (repeatable, required)
        #[arg(long, required = true)]
        only: Vec<String>,
        /// Decrypt with a key that is not an agent grant: a full recipient's
        /// MURK_KEY or MURK_KEY_FILE, such as your own. Without this, agent
        /// exec needs an agent grant key
        #[arg(long)]
        allow_operator_key: bool,
        /// Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)
        #[arg(long)]
        allow_reserved: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
        /// Command and arguments to run
        ///
        /// Put murk options such as `--only` before the command. murk passes
        /// everything after the command name to the command, so
        /// `murk agent exec echo hi --only FOO` fails with a missing `--only`.
        #[arg(required = true)]
        command: Vec<String>,
    },

    /// Mint a scoped ephemeral key that can read only the named secrets (experimental)
    Grant {
        /// Grant name (used to revoke it later)
        #[arg(long)]
        name: String,
        /// Secrets this grant can read (repeatable, required)
        #[arg(long, required = true)]
        only: Vec<String>,
        /// Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry
        #[arg(long, default_value = "2h")]
        ttl: String,
        /// Replace the grant with this name: revoke its key, mint a fresh one. Without this, murk
        /// refuses a name that still has a grant record, and an expired grant keeps its record
        /// until the next vault write
        #[arg(long)]
        renew: bool,
        /// Where to write the agent key: a path, or `-` for stdout
        #[arg(long)]
        out: Option<String>,
        /// Replace a file already at --out (refused by default)
        #[arg(long, requires = "out")]
        force: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Mint a scoped grant and print how to run the agent safely (experimental)
    ///
    /// With `--allow-tag`, murk first sets the agent allow-list to those tags.
    Init {
        /// Grant name (used to revoke it later)
        #[arg(long)]
        name: String,
        /// Secrets the agent can read (repeatable, required)
        #[arg(long, required = true)]
        only: Vec<String>,
        /// Set the agent allow-list to these tags before granting (repeatable)
        #[arg(long = "allow-tag", value_parser = NewText::LINE)]
        allow_tag: Vec<String>,
        /// Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry
        #[arg(long, default_value = "2h")]
        ttl: String,
        /// Where to write the agent key: a path, or `-` for stdout
        #[arg(long)]
        out: Option<String>,
        /// Replace a file already at --out (refused by default)
        #[arg(long, requires = "out")]
        force: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// List active agent grants and their TTLs (experimental)
    Ls {
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Report which credentials this process can reach, without printing key
    /// material (experimental)
    ///
    /// Shows each key that MURK_KEY and MURK_KEY_FILE name and whether it is
    /// an agent grant, whether a retiring key is named (MURK_RETIRING_KEY_FILE
    /// or --retiring-key: the operator's legacy key, never opened), whether a
    /// candidate key path for this vault exists here, whether ~/.config/murk/keys is
    /// listable, and whether MURK_AGENT and strict mode are on. Exits 1 when
    /// it finds an operator key or a retiring key, cannot read the key store
    /// (or HOME is unset), or cannot confirm a named key is a grant, so a
    /// container recipe or CI step can fail on it. A key variable that is set
    /// but is not valid text, and a key file that is not a regular file, are
    /// not confirmed: the check never takes the variable for unset and never
    /// waits on the file. With no key named and an empty or absent key store
    /// it exits 0. It checks only this HOME's key store and the keys this
    /// process names: a pass does not verify isolation
    Check {
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Revoke an agent grant (experimental)
    ///
    /// The grant's key can still decrypt old versions of the vault from git
    /// history, so rotate the secrets it could read: pass `--rotate`, or answer
    /// the prompt on a terminal.
    Revoke {
        /// Grant name
        name: String,
        /// Rotate the secrets the grant could read, in the same run. murk stores
        /// a new value for each. It does not rotate them at the provider
        #[arg(long)]
        rotate: bool,
        /// With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)
        #[arg(long, value_name = "FILE", requires = "rotate")]
        values_from: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Add `murk mcp` to an AI client's MCP config and mint a scoped grant for it (experimental)
    Connect {
        /// Client to configure: claude, cursor, vscode, zed, gemini, omp or codex.
        /// Omit it to configure every client that already has a config file or
        /// marker directory (such as `.cursor/`) next to the vault
        client: Option<String>,
        /// Secrets the agent may read (repeatable, required)
        #[arg(long, required = true)]
        only: Vec<String>,
        /// Set the agent allow-list to these tags before granting (repeatable)
        #[arg(long = "allow-tag", value_parser = NewText::LINE)]
        allow_tag: Vec<String>,
        /// Also enable the `murk_exec` tool in the MCP server (writes `--allow-exec` into the client config)
        #[arg(long)]
        allow_exec: bool,
        /// Grant time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry
        #[arg(long, default_value = "2h")]
        ttl: String,
        /// Grant name (used to disconnect/revoke it later)
        #[arg(long, default_value = "mcp")]
        name: String,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Remove murk's entry from an AI editor's MCP config (experimental)
    ///
    /// With no CLIENT, murk clears every configured editor. The grant stays
    /// live unless you pass `--rotate`, which also revokes the grant named by
    /// `--name` and rotates the secrets it could read.
    Disconnect {
        /// Editor to disconnect. Omit for every configured editor
        client: Option<String>,
        /// Revoke the grant and rotate the secrets it could read
        #[arg(long)]
        rotate: bool,
        /// Grant name to revoke with --rotate
        #[arg(long, default_value = "mcp")]
        name: String,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },
}

#[derive(Subcommand)]
pub enum CircleCommand {
    /// Add a recipient to the vault
    ///
    /// GitHub usernames ignore case. murk stores new GitHub display names in lowercase.
    Authorize {
        /// Public key (age1...), ssh:path, ssh: (default ~/.ssh/id_ed25519.pub), or github:username (experimental). A post-quantum vault takes only a key bundle (`murk init --pq` prints one)
        pubkey: String,
        /// Display name for this recipient
        #[arg(long, value_parser = NewText::LINE)]
        name: Option<String>,
        /// Also add the new recipient to this group (experimental)
        #[arg(long)]
        group: Option<String>,
        /// Accept changed GitHub keys. Without it, authorize stops when a user's keys differ from the pinned set
        #[arg(long)]
        force: bool,
        /// Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519
        #[arg(long)]
        allow_ssh_rsa: bool,
        /// Post-quantum vaults: do not ask to compare the bundle's pair with the new member; the pair stays unverified
        #[arg(long)]
        yes: bool,
        /// Post-quantum vaults: the pair you checked with the new member out of band
        #[arg(long, num_args = 2, value_names = ["RECIPIENT_FP", "SIGNER_FP"])]
        pair: Option<Vec<String>>,
        /// Post-quantum vaults: the new member's key bundle from a file (`-` for stdin), compared with the one given
        #[arg(long, value_name = "FILE")]
        bundle: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Remove a recipient from the vault
    ///
    /// In a 3.x vault, a GitHub name ignores case. murk removes and lists every key that matches it.
    Revoke {
        /// Recipient pubkey, display name, or github:username
        recipient: String,
        /// Rotate the secrets they had access to in the same session
        #[arg(long)]
        rotate: bool,
        /// With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)
        #[arg(long, value_name = "FILE", requires = "rotate")]
        values_from: Option<String>,
        /// Revoke every key of a multi-key GitHub user without confirmation
        #[arg(long)]
        force: bool,
        /// Revoke even if a group that holds values is left with no member who is a recipient
        #[arg(long)]
        allow_orphan: bool,
        /// Post-quantum vaults: delete this group, which holds the revoked member and which you cannot give a new key, with its values (repeat for more groups)
        #[arg(long = "delete-groups", value_name = "GROUP")]
        delete_groups: Vec<String>,
        /// Post-quantum vaults: do not ask before deleting the groups --delete-groups names. 3.x vaults: while a move to post-quantum keys is under way, do not ask before deleting the revoked member's private values
        #[arg(long)]
        yes: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)
    ///
    /// Each member runs `murk circle migrate --to-key FILE`, which publishes a statement that your
    /// legacy key and the post-quantum key in FILE both sign. Commit and push the vault after it.
    /// When every member handed over and every group and private value is staged, one member who
    /// handed over runs `murk circle migrate --finish --to-key FILE` from a committed vault, which
    /// writes the post-quantum vault.
    Migrate {
        /// Your post-quantum key (AGE-SECRET-KEY-PQ-1…). When FILE does not exist, murk makes a new key there and shows its recovery phrase
        #[arg(long, value_name = "FILE", required_unless_present = "status")]
        to_key: Option<String>,
        /// Replace your handover statement with one to the key in FILE
        #[arg(long, requires = "to_key", conflicts_with = "finish")]
        replace: bool,
        /// Switch the vault to post-quantum keys, signed with the key in FILE, which must be the key you handed over to. Needs every member to have handed over and every group and private value to be staged, and the vault committed in git
        #[arg(long, requires = "to_key")]
        finish: bool,
        /// With --finish, delete this group and its values instead of staging it (repeat for more groups)
        #[arg(long = "delete-groups", value_name = "GROUP", requires = "finish")]
        delete_groups: Vec<String>,
        /// With --finish, drop the private values of this member instead of waiting for them to stage them: the group or shared value then applies (repeat for more members)
        #[arg(long = "drop-private", value_name = "MEMBER", requires = "finish")]
        drop_private: Vec<String>,
        /// With --finish, write back the switch this machine kept, after it was lost before its commit
        #[arg(long, requires = "finish")]
        resume: bool,
        /// A member's new pair you checked out of band: the recipient fingerprint and the signer fingerprint of the key they handed over to. Lets you stage a group, or switch, for a handover this machine cannot prove. Repeat it for each member
        #[arg(
            long,
            num_args = 2,
            action = clap::ArgAction::Append,
            value_names = ["RECIPIENT_FP", "SIGNER_FP"],
            requires = "to_key"
        )]
        pair: Vec<String>,
        /// Show which members have handed over and what is missing. Writes nothing
        #[arg(long, conflicts_with_all = ["to_key", "replace", "yes"])]
        status: bool,
        /// Do not ask before handing over, staging or switching. Needed under MURK_STRICT and without a terminal; it never confirms a member's pair
        #[arg(long)]
        yes: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },
}

#[derive(Subcommand)]
pub enum GroupCommand {
    /// Create a new recipient group (you become its first member)
    Create {
        /// Group name
        name: String,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// List groups and their members
    Ls {
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Add a member to a group
    Add {
        /// Group name
        name: String,
        /// Recipient pubkey or display name to add. In a 3.x vault, GitHub display names ignore case and must match one key.
        #[arg(long)]
        member: String,
        /// Post-quantum vaults: do not ask to compare the member's pair; a pair held on another member's word stays as it was
        #[arg(long)]
        yes: bool,
        /// Post-quantum vaults: the member's pair you checked out of band
        #[arg(long, num_args = 2, value_names = ["RECIPIENT_FP", "SIGNER_FP"])]
        pair: Option<Vec<String>>,
        /// Post-quantum vaults: the member's key bundle from a file (`-` for stdin), the source of their signing key
        #[arg(long, value_name = "FILE")]
        bundle: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Remove a member from a group, or delete the group entirely
    Rm {
        /// Group name
        name: String,
        /// Recipient pubkey or display name to remove (omit to delete the group). In a 3.x vault, GitHub display names ignore case and must match one key.
        #[arg(long)]
        member: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Post-quantum vaults: check each member's pair out of band and publish the pairs you confirm
    Confirm {
        /// Group name
        name: String,
        /// Do not ask: confirms nothing a terminal comparison or --pair does not
        #[arg(long)]
        yes: bool,
        /// The pair of one member, checked out of band
        #[arg(long, num_args = 2, value_names = ["RECIPIENT_FP", "SIGNER_FP"])]
        pair: Option<Vec<String>>,
        /// One member's key bundle from a file (`-` for stdin)
        #[arg(long, value_name = "FILE")]
        bundle: Option<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },
}

#[derive(Subcommand)]
pub enum PolicyCommand {
    /// Show the agent access policy (works without a key)
    Show {
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Set the agent allow-list: agents may only receive secrets carrying one of these tags
    ///
    /// In a 3.x vault, each grant loses the keys the new list does not allow,
    /// with its copies, and murk names each key a grant lost that still holds
    /// a shared or group value. A key a grant lost owes a rotation, unless the
    /// same save replaced the value the grant could read. Loosening the list
    /// later gives nothing back.
    ///
    /// On a 4.0 vault, the new list refuses a forbidden key when it is read,
    /// and the copies stored in a grant stay.
    ///
    /// In a 3.x vault, check the tag before you save: a mistyped tag cuts at
    /// once. To fix it, set the right tag, then run the command murk printed
    /// for the grant: a
    /// new grant (`murk agent init`) when the grant was removed, or `murk agent
    /// grant ... --renew` when it kept a key. The command names the grant's
    /// own keys, its time limit and always the vault; a grant that lost only
    /// keys outside its scope or group-only keys gets none. It writes the new
    /// key to the default place, so add `--out` if the agent's key lives
    /// elsewhere. The
    /// agent then needs the new key file. Do not restore the older vault file
    /// from git: on a branch where murk loaded the newer vault, it refuses the
    /// older file as a rollback.
    Set {
        /// Tag agents are allowed to receive (repeatable, required)
        #[arg(long = "allow-tag", required = true, value_parser = NewText::LINE)]
        allow_tag: Vec<String>,
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },

    /// Remove the policy. Agent mode becomes unrestricted again
    Clear {
        /// Vault filename
        #[arg(long, env = "MURK_VAULT", default_value = ".murk")]
        vault: String,
    },
}
