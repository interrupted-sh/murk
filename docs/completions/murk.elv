
use builtin;
use str;

set edit:completion:arg-completer[murk] = {|@words|
    fn spaces {|n|
        builtin:repeat $n ' ' | str:join ''
    }
    fn cand {|text desc|
        edit:complex-candidate $text &display=$text' '(spaces (- 14 (wcswidth $text)))$desc
    }
    var command = 'murk'
    for word $words[1..-1] {
        if (str:has-prefix $word '-') {
            break
        }
        set command = $command';'$word
    }
    var completions = [
        &'murk'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
            cand init 'Initialize a vault or reuse its existing key'
            cand env 'Write a .envrc for direnv integration'
            cand restore 'Print the key encoded by a BIP39 recovery phrase (saves nothing)'
            cand recover 'Print the BIP39 recovery phrase for your age key'
            cand add 'Add or update a secret'
            cand generate 'Generate a random secret and store it'
            cand rotate 'Rotate secrets with new values'
            cand rm 'Remove a secret'
            cand get 'Get a single decrypted value'
            cand edit 'Edit secrets in $EDITOR (experimental)'
            cand ls 'List all secret names'
            cand export 'Export all secrets as shell export statements'
            cand import 'Import secrets from a .env file'
            cand describe 'Set a secret''s description, example, tags and rotation or expiry policy'
            cand info 'Show public schema and key info'
            cand skeleton 'Export schema-only vault with no secrets or recipients'
            cand exec 'Run a command with secrets injected as environment variables'
            cand agent 'Give AI agents scoped, time-limited access to secrets (experimental)'
            cand mcp 'Run an MCP (Model Context Protocol) stdio server for AI agents (experimental)'
            cand policy 'Manage the agent access policy (experimental)'
            cand circle 'Manage recipients'
            cand authorize 'Add a recipient to the vault'
            cand revoke 'Remove a recipient from the vault'
            cand group 'Manage recipient groups (experimental)'
            cand salvage 'Post-quantum vaults: show the values of a revision from before a revoke, which this machine refuses to load'
            cand verify 'Verify vault integrity without exporting secrets'
            cand trust 'Review who signed the vault and what changed, then trust it on this machine'
            cand doctor 'Check the surrounding repo for hygiene issues'
            cand scan 'Scan files for leaked secret values'
            cand diff 'Show secret and access changes vs a git ref (experimental)'
            cand setup-merge-driver 'Configure git to use murk''s merge driver for vault files named `*.murk` or `.murk.*` (experimental)'
            cand merge-driver 'Git merge driver for .murk vault files (called by git, experimental)'
            cand completion 'Generate or install shell completions'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;init'= {
            cand --vault 'Vault filename'
            cand --re-add 'With --from-copy: keep a key this machine recorded as removed from the old vault in the new vault (repeatable). Give the full recipient fingerprint (SHA256:…) or public key, not a name'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --reuse-key 'When another vault in this directory already has a key stored on this machine, use the key that MURK_KEY or MURK_KEY_FILE names for this vault, without asking. With neither set, stop instead of making a new key'
            cand --separate-key 'Make a new key for this vault, without asking, also when MURK_KEY or MURK_KEY_FILE names a key. A key already stored for this vault on this machine is kept: init makes no second one'
            cand --pq 'Make or reuse a post-quantum key, and in a directory with no vault make a post-quantum vault (format 4.0). Prints the key bundle a member authorizes you with'
            cand --from-copy 'With --pq: give the post-quantum vault at --vault, a copy that carries the id of a vault this machine already knows, its own new id, after a review at the terminal. Its values are carried; other members'' private values and every agent grant are not'
            cand --yes 'With --from-copy: refused, as the copy needs a review at the terminal'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;env'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;restore'= {
            cand --vault 'Vault filename, for the restored-identity recipient check'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;recover'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;add'= {
            cand --desc 'Description of the secret'
            cand --example 'Example value'
            cand --group 'Who can read the secret: `everyone`, `me` (a private value for you only) or a group name (experimental). Omit it to keep an existing secret''s tier. A new secret is shared with everyone'
            cand --tag 'Tag for grouping (repeatable)'
            cand --salvaged-from 'Post-quantum vaults: add a value again that `murk salvage` marked owed rotation in this commit (the full commit id it printed). The entry keeps its `revoked_at` mark. Needs --group with the value''s audience in that commit'
            cand --pair 'With --salvaged-from: the signer''s pair you checked out of band'
            cand --bundle 'With --salvaged-from: the signer''s key bundle from a file, compared at the terminal (not `-`: the value is read from stdin)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --scoped 'Deprecated alias for `--group me`'
            cand --rotated 'Post-quantum vaults: state that this value was rotated at its source, which clears the key''s `revoked_at` mark (a plain write keeps it)'
            cand --unattributed 'With --salvaged-from: check only the revision''s integrity, not its signer'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;generate'= {
            cand --length 'Length in bytes'
            cand --desc 'Description of the secret'
            cand --example 'Example value'
            cand --group 'Who can read the secret: `everyone`, `me` (a private value for you only) or a group name (experimental). Omit it to keep an existing secret''s tier. A new secret is shared with everyone'
            cand --tag 'Tag for grouping (repeatable)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --hex 'Encode the value as hex instead of URL-safe base64'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;rotate'= {
            cand --length 'Length in bytes for generated values'
            cand --values-from 'Read new values from a dotenv file of KEY=value lines (`-` for stdin), matched by secret name'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --all 'Rotate all secrets in the vault'
            cand --generate 'Generate random values instead of prompting (refused with `--all`)'
            cand --hex 'Encode generated values as hex instead of URL-safe base64'
            cand --list 'List the secrets that need rotation instead of rotating (exits 1 if any do)'
            cand --json 'Print the listing as a JSON object with `verified` and `issues`. Rotation findings alone do not make this form fail'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;rm'= {
            cand --group 'Remove only the value held by this group, which must have no member who is a recipient'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;get'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;edit'= {
            cand --group 'Edit this group''s values instead of shared secrets. `me` means your private values. A group name is experimental'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --scoped 'Deprecated alias for `--group me`. Edits your private values instead of shared secrets'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;ls'= {
            cand --tag 'Filter by tag (repeatable)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output as JSON'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;export'= {
            cand --tag 'Filter by tag (repeatable)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output as JSON'
            cand --allow-reserved 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;import'= {
            cand --group 'Who can read the imported secrets: `everyone`, `me` (private values for you only) or a group name (experimental). Omit it to keep each existing secret''s tier. New secrets are shared with everyone'
            cand --example 'Example value applied to every imported secret'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --force 'Overwrite existing secrets. Without it, import stops if any secret already exists'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;describe'= {
            cand --example 'Example value. Omitting it clears the current example'
            cand --tag 'Tag for grouping (repeatable, replaces existing tags)'
            cand --rotate-every 'Rotation interval, e.g. `90d` or `90` (days). `never` clears it'
            cand --expires 'Hard expiry date, e.g. `2026-09-01`. `never` clears it'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;info'= {
            cand --tag 'Filter by tag (repeatable)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output as JSON'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;skeleton'= {
            cand -o 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout'
            cand --output 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;exec'= {
            cand --only 'Inject only these secrets (repeatable)'
            cand --tag 'Filter by tag (repeatable)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --clean-env 'Start the command with only the injected secrets plus PATH, HOME and TERM on Unix'
            cand --allow-reserved 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;agent'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
            cand plan 'Emit schema-only context safe to paste into an AI agent prompt (experimental)'
            cand exec 'Run a command with strict agent-safe defaults (experimental)'
            cand grant 'Mint a scoped ephemeral key that can read only the named secrets (experimental)'
            cand init 'Mint a scoped grant and print how to run the agent safely (experimental)'
            cand ls 'List active agent grants and their TTLs (experimental)'
            cand check 'Report which credentials this process can reach, without printing key material (experimental)'
            cand revoke 'Revoke an agent grant (experimental)'
            cand connect 'Add `murk mcp` to an AI client''s MCP config and mint a scoped grant for it (experimental)'
            cand disconnect 'Remove murk''s entry from an AI editor''s MCP config (experimental)'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;agent;plan'= {
            cand --tag 'Filter by tag (repeatable)'
            cand -o 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout'
            cand --output 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output as JSON'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;agent;exec'= {
            cand --only 'Inject only these secrets (repeatable, required)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --allow-operator-key 'Decrypt with a key that is not an agent grant: a full recipient''s MURK_KEY or MURK_KEY_FILE, such as your own. Without this, agent exec needs an agent grant key'
            cand --allow-reserved 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;agent;grant'= {
            cand --name 'Grant name (used to revoke it later)'
            cand --only 'Secrets this grant can read (repeatable, required)'
            cand --ttl 'Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry'
            cand --out 'Where to write the agent key: a path, or `-` for stdout'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --renew 'Replace the grant with this name: revoke its key, mint a fresh one. Without this, murk refuses a name that still has a grant record, and an expired grant keeps its record until the next vault write'
            cand --force 'Replace a file already at --out (refused by default)'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;agent;init'= {
            cand --name 'Grant name (used to revoke it later)'
            cand --only 'Secrets the agent can read (repeatable, required)'
            cand --allow-tag 'Set the agent allow-list to these tags before granting (repeatable)'
            cand --ttl 'Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry'
            cand --out 'Where to write the agent key: a path, or `-` for stdout'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --force 'Replace a file already at --out (refused by default)'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;agent;ls'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output as JSON'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;agent;check'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;agent;revoke'= {
            cand --values-from 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --rotate 'Rotate the secrets the grant could read, in the same run. murk stores a new value for each. It does not rotate them at the provider'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;agent;connect'= {
            cand --only 'Secrets the agent may read (repeatable, required)'
            cand --allow-tag 'Set the agent allow-list to these tags before granting (repeatable)'
            cand --ttl 'Grant time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry'
            cand --name 'Grant name (used to disconnect/revoke it later)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --allow-exec 'Also enable the `murk_exec` tool in the MCP server (writes `--allow-exec` into the client config)'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;agent;disconnect'= {
            cand --name 'Grant name to revoke with --rotate'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --rotate 'Revoke the grant and rotate the secrets it could read'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;agent;help'= {
            cand plan 'Emit schema-only context safe to paste into an AI agent prompt (experimental)'
            cand exec 'Run a command with strict agent-safe defaults (experimental)'
            cand grant 'Mint a scoped ephemeral key that can read only the named secrets (experimental)'
            cand init 'Mint a scoped grant and print how to run the agent safely (experimental)'
            cand ls 'List active agent grants and their TTLs (experimental)'
            cand check 'Report which credentials this process can reach, without printing key material (experimental)'
            cand revoke 'Revoke an agent grant (experimental)'
            cand connect 'Add `murk mcp` to an AI client''s MCP config and mint a scoped grant for it (experimental)'
            cand disconnect 'Remove murk''s entry from an AI editor''s MCP config (experimental)'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;agent;help;plan'= {
        }
        &'murk;agent;help;exec'= {
        }
        &'murk;agent;help;grant'= {
        }
        &'murk;agent;help;init'= {
        }
        &'murk;agent;help;ls'= {
        }
        &'murk;agent;help;check'= {
        }
        &'murk;agent;help;revoke'= {
        }
        &'murk;agent;help;connect'= {
        }
        &'murk;agent;help;disconnect'= {
        }
        &'murk;agent;help;help'= {
        }
        &'murk;mcp'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --allow-exec 'Enable the murk_exec tool, which runs commands with the grant''s secrets injected'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;policy'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
            cand show 'Show the agent access policy (works without a key)'
            cand set 'Set the agent allow-list: agents may only receive secrets carrying one of these tags'
            cand clear 'Remove the policy. Agent mode becomes unrestricted again'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;policy;show'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output as JSON'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;policy;set'= {
            cand --allow-tag 'Tag agents are allowed to receive (repeatable, required)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;policy;clear'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;policy;help'= {
            cand show 'Show the agent access policy (works without a key)'
            cand set 'Set the agent allow-list: agents may only receive secrets carrying one of these tags'
            cand clear 'Remove the policy. Agent mode becomes unrestricted again'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;policy;help;show'= {
        }
        &'murk;policy;help;set'= {
        }
        &'murk;policy;help;clear'= {
        }
        &'murk;policy;help;help'= {
        }
        &'murk;circle'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output the recipient list as JSON'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
            cand authorize 'Add a recipient to the vault'
            cand revoke 'Remove a recipient from the vault'
            cand migrate 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;circle;authorize'= {
            cand --name 'Display name for this recipient'
            cand --group 'Also add the new recipient to this group (experimental)'
            cand --pair 'Post-quantum vaults: the pair you checked with the new member out of band'
            cand --bundle 'Post-quantum vaults: the new member''s key bundle from a file (`-` for stdin), compared with the one given'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --force 'Accept changed GitHub keys. Without it, authorize stops when a user''s keys differ from the pinned set'
            cand --allow-ssh-rsa 'Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519'
            cand --yes 'Post-quantum vaults: do not ask to compare the bundle''s pair with the new member; the pair stays unverified'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;circle;revoke'= {
            cand --values-from 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)'
            cand --delete-groups 'Post-quantum vaults: delete this group, which holds the revoked member and which you cannot give a new key, with its values (repeat for more groups)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --rotate 'Rotate the secrets they had access to in the same session'
            cand --force 'Revoke every key of a multi-key GitHub user without confirmation'
            cand --allow-orphan 'Revoke even if a group that holds values is left with no member who is a recipient'
            cand --yes 'Post-quantum vaults: do not ask before deleting the groups --delete-groups names. 3.x vaults: while a move to post-quantum keys is under way, do not ask before deleting the revoked member''s private values'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;circle;migrate'= {
            cand --to-key 'Your post-quantum key (AGE-SECRET-KEY-PQ-1…). When FILE does not exist, murk makes a new key there and shows its recovery phrase'
            cand --delete-groups 'With --finish, delete this group and its values instead of staging it (repeat for more groups)'
            cand --drop-private 'With --finish, drop the private values of this member instead of waiting for them to stage them: the group or shared value then applies (repeat for more members)'
            cand --pair 'A member''s new pair you checked out of band: the recipient fingerprint and the signer fingerprint of the key they handed over to. Lets you stage a group, or switch, for a handover this machine cannot prove. Repeat it for each member'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --replace 'Replace your handover statement with one to the key in FILE'
            cand --finish 'Switch the vault to post-quantum keys, signed with the key in FILE, which must be the key you handed over to. Needs every member to have handed over and every group and private value to be staged, and the vault committed in git'
            cand --resume 'With --finish, write back the switch this machine kept, after it was lost before its commit'
            cand --status 'Show which members have handed over and what is missing. Writes nothing'
            cand --yes 'Do not ask before handing over, staging or switching. Needed under MURK_STRICT and without a terminal; it never confirms a member''s pair'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;circle;help'= {
            cand authorize 'Add a recipient to the vault'
            cand revoke 'Remove a recipient from the vault'
            cand migrate 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;circle;help;authorize'= {
        }
        &'murk;circle;help;revoke'= {
        }
        &'murk;circle;help;migrate'= {
        }
        &'murk;circle;help;help'= {
        }
        &'murk;authorize'= {
            cand --name 'Display name for this recipient'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --force 'Accept changed GitHub keys. Without it, authorize stops when a user''s keys differ from the pinned set'
            cand --allow-ssh-rsa 'Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;revoke'= {
            cand --values-from 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --rotate 'Rotate the secrets they had access to in the same session'
            cand --force 'Revoke every key of a multi-key GitHub user without confirmation'
            cand --allow-orphan 'Revoke even if a group that holds values is left with no member who is a recipient'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;group'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
            cand create 'Create a new recipient group (you become its first member)'
            cand ls 'List groups and their members'
            cand add 'Add a member to a group'
            cand rm 'Remove a member from a group, or delete the group entirely'
            cand confirm 'Post-quantum vaults: check each member''s pair out of band and publish the pairs you confirm'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;group;create'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;group;ls'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output as JSON'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;group;add'= {
            cand --member 'Recipient pubkey or display name to add. In a 3.x vault, GitHub display names ignore case and must match one key'
            cand --pair 'Post-quantum vaults: the member''s pair you checked out of band'
            cand --bundle 'Post-quantum vaults: the member''s key bundle from a file (`-` for stdin), the source of their signing key'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --yes 'Post-quantum vaults: do not ask to compare the member''s pair; a pair held on another member''s word stays as it was'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;group;rm'= {
            cand --member 'Recipient pubkey or display name to remove (omit to delete the group). In a 3.x vault, GitHub display names ignore case and must match one key'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;group;confirm'= {
            cand --pair 'The pair of one member, checked out of band'
            cand --bundle 'One member''s key bundle from a file (`-` for stdin)'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --yes 'Do not ask: confirms nothing a terminal comparison or --pair does not'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;group;help'= {
            cand create 'Create a new recipient group (you become its first member)'
            cand ls 'List groups and their members'
            cand add 'Add a member to a group'
            cand rm 'Remove a member from a group, or delete the group entirely'
            cand confirm 'Post-quantum vaults: check each member''s pair out of band and publish the pairs you confirm'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;group;help;create'= {
        }
        &'murk;group;help;ls'= {
        }
        &'murk;group;help;add'= {
        }
        &'murk;group;help;rm'= {
        }
        &'murk;group;help;confirm'= {
        }
        &'murk;group;help;help'= {
        }
        &'murk;salvage'= {
            cand --pair 'The signer''s pair you checked out of band'
            cand --bundle 'The signer''s key bundle from a file (`-` for stdin), compared at the terminal'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --json 'Output JSON on stdout; the review stays on the terminal'
            cand --unattributed 'Check only the revision''s integrity, not who signed it: every value is marked owed rotation'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;verify'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --signature-only 'Check only the vault signature, with no key'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;trust'= {
            cand --re-add 'Trust a key this machine recorded as removed from the vault, or holds as a revoked agent grant, again. In 4.0, give the full recipient fingerprint (SHA256:…) or public key. In recovery, give the full fingerprint, or the legacy key this machine''s move record maps. A 3.x vault also accepts a name: GitHub display names ignore case, and if the name matches more than one recorded removal or revoked grant key, use a public key. Repeat for each key. A vault signed by or listing a removed key, or holding a revoked grant, is never trusted without it'
            cand --shares-identity-with 'Another vault file in this checkout with the same vault id. murk cannot tell two files with one vault id apart, and refuses such a vault. Review both files, then name the other file here: this machine trusts the vault at --vault and refuses the other path from then on'
            cand --unverify 'Post-quantum vaults: clear the verified flag of the pair this machine records for this recipient fingerprint, after a comparison at a terminal. Takes no other flag'
            cand --forget-branch 'Post-quantum vaults: forget what this machine recorded for this branch (its mark, and the groups, epochs, members and value record kept at the mark), to make room in a trust file that grew too large. Asks at a terminal first; never under --yes, in agent context or under MURK_STRICT. The checked-out branch is refused. Takes no other flag but --vault'
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --yes 'Accept without asking, for scripts. Review the vault first'
            cand --print-key 'Print your own trusted-signer entry (for MURK_TRUSTED_SIGNERS), in the form of the vault: in a 3.x vault also the signing-key fingerprint (for teammates to confirm). Then exit'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;doctor'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;scan'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;diff'= {
            cand --vault 'Vault filename'
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand --show-values 'Show actual values (not just secret names)'
            cand --json 'Output JSON: {"secrets": [...], "changes": [...]} (values only with --show-values)'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;setup-merge-driver'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;merge-driver'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;completion'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
            cand generate 'Print completions to stdout'
            cand install 'Install completions under your home directory'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;completion;generate'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help'
            cand --help 'Print help'
        }
        &'murk;completion;install'= {
            cand --retiring-key 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault'
            cand -h 'Print help (see more with ''--help'')'
            cand --help 'Print help (see more with ''--help'')'
        }
        &'murk;completion;help'= {
            cand generate 'Print completions to stdout'
            cand install 'Install completions under your home directory'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;completion;help;generate'= {
        }
        &'murk;completion;help;install'= {
        }
        &'murk;completion;help;help'= {
        }
        &'murk;help'= {
            cand init 'Initialize a vault or reuse its existing key'
            cand env 'Write a .envrc for direnv integration'
            cand restore 'Print the key encoded by a BIP39 recovery phrase (saves nothing)'
            cand recover 'Print the BIP39 recovery phrase for your age key'
            cand add 'Add or update a secret'
            cand generate 'Generate a random secret and store it'
            cand rotate 'Rotate secrets with new values'
            cand rm 'Remove a secret'
            cand get 'Get a single decrypted value'
            cand edit 'Edit secrets in $EDITOR (experimental)'
            cand ls 'List all secret names'
            cand export 'Export all secrets as shell export statements'
            cand import 'Import secrets from a .env file'
            cand describe 'Set a secret''s description, example, tags and rotation or expiry policy'
            cand info 'Show public schema and key info'
            cand skeleton 'Export schema-only vault with no secrets or recipients'
            cand exec 'Run a command with secrets injected as environment variables'
            cand agent 'Give AI agents scoped, time-limited access to secrets (experimental)'
            cand mcp 'Run an MCP (Model Context Protocol) stdio server for AI agents (experimental)'
            cand policy 'Manage the agent access policy (experimental)'
            cand circle 'Manage recipients'
            cand authorize 'Add a recipient to the vault'
            cand revoke 'Remove a recipient from the vault'
            cand group 'Manage recipient groups (experimental)'
            cand salvage 'Post-quantum vaults: show the values of a revision from before a revoke, which this machine refuses to load'
            cand verify 'Verify vault integrity without exporting secrets'
            cand trust 'Review who signed the vault and what changed, then trust it on this machine'
            cand doctor 'Check the surrounding repo for hygiene issues'
            cand scan 'Scan files for leaked secret values'
            cand diff 'Show secret and access changes vs a git ref (experimental)'
            cand setup-merge-driver 'Configure git to use murk''s merge driver for vault files named `*.murk` or `.murk.*` (experimental)'
            cand merge-driver 'Git merge driver for .murk vault files (called by git, experimental)'
            cand completion 'Generate or install shell completions'
            cand help 'Print this message or the help of the given subcommand(s)'
        }
        &'murk;help;init'= {
        }
        &'murk;help;env'= {
        }
        &'murk;help;restore'= {
        }
        &'murk;help;recover'= {
        }
        &'murk;help;add'= {
        }
        &'murk;help;generate'= {
        }
        &'murk;help;rotate'= {
        }
        &'murk;help;rm'= {
        }
        &'murk;help;get'= {
        }
        &'murk;help;edit'= {
        }
        &'murk;help;ls'= {
        }
        &'murk;help;export'= {
        }
        &'murk;help;import'= {
        }
        &'murk;help;describe'= {
        }
        &'murk;help;info'= {
        }
        &'murk;help;skeleton'= {
        }
        &'murk;help;exec'= {
        }
        &'murk;help;agent'= {
            cand plan 'Emit schema-only context safe to paste into an AI agent prompt (experimental)'
            cand exec 'Run a command with strict agent-safe defaults (experimental)'
            cand grant 'Mint a scoped ephemeral key that can read only the named secrets (experimental)'
            cand init 'Mint a scoped grant and print how to run the agent safely (experimental)'
            cand ls 'List active agent grants and their TTLs (experimental)'
            cand check 'Report which credentials this process can reach, without printing key material (experimental)'
            cand revoke 'Revoke an agent grant (experimental)'
            cand connect 'Add `murk mcp` to an AI client''s MCP config and mint a scoped grant for it (experimental)'
            cand disconnect 'Remove murk''s entry from an AI editor''s MCP config (experimental)'
        }
        &'murk;help;agent;plan'= {
        }
        &'murk;help;agent;exec'= {
        }
        &'murk;help;agent;grant'= {
        }
        &'murk;help;agent;init'= {
        }
        &'murk;help;agent;ls'= {
        }
        &'murk;help;agent;check'= {
        }
        &'murk;help;agent;revoke'= {
        }
        &'murk;help;agent;connect'= {
        }
        &'murk;help;agent;disconnect'= {
        }
        &'murk;help;mcp'= {
        }
        &'murk;help;policy'= {
            cand show 'Show the agent access policy (works without a key)'
            cand set 'Set the agent allow-list: agents may only receive secrets carrying one of these tags'
            cand clear 'Remove the policy. Agent mode becomes unrestricted again'
        }
        &'murk;help;policy;show'= {
        }
        &'murk;help;policy;set'= {
        }
        &'murk;help;policy;clear'= {
        }
        &'murk;help;circle'= {
            cand authorize 'Add a recipient to the vault'
            cand revoke 'Remove a recipient from the vault'
            cand migrate 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)'
        }
        &'murk;help;circle;authorize'= {
        }
        &'murk;help;circle;revoke'= {
        }
        &'murk;help;circle;migrate'= {
        }
        &'murk;help;authorize'= {
        }
        &'murk;help;revoke'= {
        }
        &'murk;help;group'= {
            cand create 'Create a new recipient group (you become its first member)'
            cand ls 'List groups and their members'
            cand add 'Add a member to a group'
            cand rm 'Remove a member from a group, or delete the group entirely'
            cand confirm 'Post-quantum vaults: check each member''s pair out of band and publish the pairs you confirm'
        }
        &'murk;help;group;create'= {
        }
        &'murk;help;group;ls'= {
        }
        &'murk;help;group;add'= {
        }
        &'murk;help;group;rm'= {
        }
        &'murk;help;group;confirm'= {
        }
        &'murk;help;salvage'= {
        }
        &'murk;help;verify'= {
        }
        &'murk;help;trust'= {
        }
        &'murk;help;doctor'= {
        }
        &'murk;help;scan'= {
        }
        &'murk;help;diff'= {
        }
        &'murk;help;setup-merge-driver'= {
        }
        &'murk;help;merge-driver'= {
        }
        &'murk;help;completion'= {
            cand generate 'Print completions to stdout'
            cand install 'Install completions under your home directory'
        }
        &'murk;help;completion;generate'= {
        }
        &'murk;help;completion;install'= {
        }
        &'murk;help;help'= {
        }
    ]
    $completions[$command]
}
