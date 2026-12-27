# Print an optspec for argparse to handle cmd's options that are independent of any subcommand.
function __fish_murk_global_optspecs
    string join \n retiring-key= h/help
end

function __fish_murk_needs_command
    # Figure out if the current invocation already has a command.
    set -l cmd (commandline -opc)
    set -e cmd[1]
    argparse -s (__fish_murk_global_optspecs) -- $cmd 2>/dev/null
    or return
    if set -q argv[1]
        # Also print the command, so this can be used to figure out what it is.
        echo $argv[1]
        return 1
    end
    return 0
end

function __fish_murk_using_subcommand
    set -l cmd (__fish_murk_needs_command)
    test -z "$cmd"
    and return 1
    contains -- $cmd[1] $argv
end

complete -c murk -n "__fish_murk_needs_command" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_needs_command" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_needs_command" -f -a "init" -d 'Initialize a vault or reuse its existing key'
complete -c murk -n "__fish_murk_needs_command" -f -a "env" -d 'Write a .envrc for direnv integration'
complete -c murk -n "__fish_murk_needs_command" -f -a "restore" -d 'Print the key encoded by a BIP39 recovery phrase (saves nothing)'
complete -c murk -n "__fish_murk_needs_command" -f -a "recover" -d 'Print the BIP39 recovery phrase for your age key'
complete -c murk -n "__fish_murk_needs_command" -f -a "add" -d 'Add or update a secret'
complete -c murk -n "__fish_murk_needs_command" -f -a "generate" -d 'Generate a random secret and store it'
complete -c murk -n "__fish_murk_needs_command" -f -a "rotate" -d 'Rotate secrets with new values'
complete -c murk -n "__fish_murk_needs_command" -f -a "rm" -d 'Remove a secret'
complete -c murk -n "__fish_murk_needs_command" -f -a "get" -d 'Get a single decrypted value'
complete -c murk -n "__fish_murk_needs_command" -f -a "edit" -d 'Edit secrets in $EDITOR (experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "ls" -d 'List all secret names'
complete -c murk -n "__fish_murk_needs_command" -f -a "export" -d 'Export all secrets as shell export statements'
complete -c murk -n "__fish_murk_needs_command" -f -a "import" -d 'Import secrets from a .env file'
complete -c murk -n "__fish_murk_needs_command" -f -a "describe" -d 'Set a secret\'s description, example, tags and rotation or expiry policy'
complete -c murk -n "__fish_murk_needs_command" -f -a "info" -d 'Show public schema and key info'
complete -c murk -n "__fish_murk_needs_command" -f -a "skeleton" -d 'Export schema-only vault with no secrets or recipients'
complete -c murk -n "__fish_murk_needs_command" -f -a "exec" -d 'Run a command with secrets injected as environment variables'
complete -c murk -n "__fish_murk_needs_command" -f -a "agent" -d 'Give AI agents scoped, time-limited access to secrets (experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "mcp" -d 'Run an MCP (Model Context Protocol) stdio server for AI agents (experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "policy" -d 'Manage the agent access policy (experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "circle" -d 'Manage recipients'
complete -c murk -n "__fish_murk_needs_command" -f -a "authorize" -d 'Add a recipient to the vault'
complete -c murk -n "__fish_murk_needs_command" -f -a "revoke" -d 'Remove a recipient from the vault'
complete -c murk -n "__fish_murk_needs_command" -f -a "group" -d 'Manage recipient groups (experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "salvage" -d 'Post-quantum vaults: show the values of a revision from before a revoke, which this machine refuses to load'
complete -c murk -n "__fish_murk_needs_command" -f -a "verify" -d 'Verify vault integrity without exporting secrets'
complete -c murk -n "__fish_murk_needs_command" -f -a "trust" -d 'Review who signed the vault and what changed, then trust it on this machine'
complete -c murk -n "__fish_murk_needs_command" -f -a "doctor" -d 'Check the surrounding repo for hygiene issues'
complete -c murk -n "__fish_murk_needs_command" -f -a "scan" -d 'Scan files for leaked secret values'
complete -c murk -n "__fish_murk_needs_command" -f -a "diff" -d 'Show secret and access changes vs a git ref (experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "setup-merge-driver" -d 'Configure git to use murk\'s merge driver for vault files named `*.murk` or `.murk.*` (experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "merge-driver" -d 'Git merge driver for .murk vault files (called by git, experimental)'
complete -c murk -n "__fish_murk_needs_command" -f -a "completion" -d 'Generate or install shell completions'
complete -c murk -n "__fish_murk_needs_command" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand init" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand init" -l re-add -d 'With --from-copy: keep a key this machine recorded as removed from the old vault in the new vault (repeatable). Give the full recipient fingerprint (SHA256:…) or public key, not a name' -r
complete -c murk -n "__fish_murk_using_subcommand init" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand init" -l reuse-key -d 'When another vault in this directory already has a key stored on this machine, use the key that MURK_KEY or MURK_KEY_FILE names for this vault, without asking. With neither set, stop instead of making a new key'
complete -c murk -n "__fish_murk_using_subcommand init" -l separate-key -d 'Make a new key for this vault, without asking, also when MURK_KEY or MURK_KEY_FILE names a key. A key already stored for this vault on this machine is kept: init makes no second one'
complete -c murk -n "__fish_murk_using_subcommand init" -l pq -d 'Make or reuse a post-quantum key, and in a directory with no vault make a post-quantum vault (format 4.0). Prints the key bundle a member authorizes you with'
complete -c murk -n "__fish_murk_using_subcommand init" -l from-copy -d 'With --pq: give the post-quantum vault at --vault, a copy that carries the id of a vault this machine already knows, its own new id, after a review at the terminal. Its values are carried; other members\' private values and every agent grant are not'
complete -c murk -n "__fish_murk_using_subcommand init" -l yes -d 'With --from-copy: refused, as the copy needs a review at the terminal'
complete -c murk -n "__fish_murk_using_subcommand init" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand env" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand env" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand env" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand restore" -l vault -d 'Vault filename, for the restored-identity recipient check' -r
complete -c murk -n "__fish_murk_using_subcommand restore" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand restore" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand recover" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand recover" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand add" -l desc -d 'Description of the secret' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l example -d 'Example value' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l group -d 'Who can read the secret: `everyone`, `me` (a private value for you only) or a group name (experimental). Omit it to keep an existing secret\'s tier. A new secret is shared with everyone' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l tag -d 'Tag for grouping (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l salvaged-from -d 'Post-quantum vaults: add a value again that `murk salvage` marked owed rotation in this commit (the full commit id it printed). The entry keeps its `revoked_at` mark. Needs --group with the value\'s audience in that commit' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l pair -d 'With --salvaged-from: the signer\'s pair you checked out of band' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l bundle -d 'With --salvaged-from: the signer\'s key bundle from a file, compared at the terminal (not `-`: the value is read from stdin)' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand add" -l scoped -d 'Deprecated alias for `--group me`'
complete -c murk -n "__fish_murk_using_subcommand add" -l rotated -d 'Post-quantum vaults: state that this value was rotated at its source, which clears the key\'s `revoked_at` mark (a plain write keeps it)'
complete -c murk -n "__fish_murk_using_subcommand add" -l unattributed -d 'With --salvaged-from: check only the revision\'s integrity, not its signer'
complete -c murk -n "__fish_murk_using_subcommand add" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand generate" -l length -d 'Length in bytes' -r
complete -c murk -n "__fish_murk_using_subcommand generate" -l desc -d 'Description of the secret' -r
complete -c murk -n "__fish_murk_using_subcommand generate" -l example -d 'Example value' -r
complete -c murk -n "__fish_murk_using_subcommand generate" -l group -d 'Who can read the secret: `everyone`, `me` (a private value for you only) or a group name (experimental). Omit it to keep an existing secret\'s tier. A new secret is shared with everyone' -r
complete -c murk -n "__fish_murk_using_subcommand generate" -l tag -d 'Tag for grouping (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand generate" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand generate" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand generate" -l hex -d 'Encode the value as hex instead of URL-safe base64'
complete -c murk -n "__fish_murk_using_subcommand generate" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand rotate" -l length -d 'Length in bytes for generated values' -r
complete -c murk -n "__fish_murk_using_subcommand rotate" -l values-from -d 'Read new values from a dotenv file of KEY=value lines (`-` for stdin), matched by secret name' -r
complete -c murk -n "__fish_murk_using_subcommand rotate" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand rotate" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand rotate" -l all -d 'Rotate all secrets in the vault'
complete -c murk -n "__fish_murk_using_subcommand rotate" -l generate -d 'Generate random values instead of prompting (refused with `--all`)'
complete -c murk -n "__fish_murk_using_subcommand rotate" -l hex -d 'Encode generated values as hex instead of URL-safe base64'
complete -c murk -n "__fish_murk_using_subcommand rotate" -l list -d 'List the secrets that need rotation instead of rotating (exits 1 if any do)'
complete -c murk -n "__fish_murk_using_subcommand rotate" -l json -d 'Print the listing as a JSON object with `verified` and `issues`. Rotation findings alone do not make this form fail'
complete -c murk -n "__fish_murk_using_subcommand rotate" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand rm" -l group -d 'Remove only the value held by this group, which must have no member who is a recipient' -r
complete -c murk -n "__fish_murk_using_subcommand rm" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand rm" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand rm" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand get" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand get" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand get" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand edit" -l group -d 'Edit this group\'s values instead of shared secrets. `me` means your private values. A group name is experimental' -r
complete -c murk -n "__fish_murk_using_subcommand edit" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand edit" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand edit" -l scoped -d 'Deprecated alias for `--group me`. Edits your private values instead of shared secrets'
complete -c murk -n "__fish_murk_using_subcommand edit" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand ls" -l tag -d 'Filter by tag (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand ls" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand ls" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand ls" -l json -d 'Output as JSON'
complete -c murk -n "__fish_murk_using_subcommand ls" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand export" -l tag -d 'Filter by tag (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand export" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand export" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand export" -l json -d 'Output as JSON'
complete -c murk -n "__fish_murk_using_subcommand export" -l allow-reserved -d 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)'
complete -c murk -n "__fish_murk_using_subcommand export" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand import" -l group -d 'Who can read the imported secrets: `everyone`, `me` (private values for you only) or a group name (experimental). Omit it to keep each existing secret\'s tier. New secrets are shared with everyone' -r
complete -c murk -n "__fish_murk_using_subcommand import" -l example -d 'Example value applied to every imported secret' -r
complete -c murk -n "__fish_murk_using_subcommand import" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand import" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand import" -l force -d 'Overwrite existing secrets. Without it, import stops if any secret already exists'
complete -c murk -n "__fish_murk_using_subcommand import" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand describe" -l example -d 'Example value. Omitting it clears the current example' -r
complete -c murk -n "__fish_murk_using_subcommand describe" -l tag -d 'Tag for grouping (repeatable, replaces existing tags)' -r
complete -c murk -n "__fish_murk_using_subcommand describe" -l rotate-every -d 'Rotation interval, e.g. `90d` or `90` (days). `never` clears it' -r
complete -c murk -n "__fish_murk_using_subcommand describe" -l expires -d 'Hard expiry date, e.g. `2026-09-01`. `never` clears it' -r
complete -c murk -n "__fish_murk_using_subcommand describe" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand describe" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand describe" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand info" -l tag -d 'Filter by tag (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand info" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand info" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand info" -l json -d 'Output as JSON'
complete -c murk -n "__fish_murk_using_subcommand info" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand skeleton" -s o -l output -d 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout' -r
complete -c murk -n "__fish_murk_using_subcommand skeleton" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand skeleton" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand skeleton" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand exec" -l only -d 'Inject only these secrets (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand exec" -l tag -d 'Filter by tag (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand exec" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand exec" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand exec" -l clean-env -d 'Start the command with only the injected secrets plus PATH, HOME and TERM on Unix'
complete -c murk -n "__fish_murk_using_subcommand exec" -l allow-reserved -d 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)'
complete -c murk -n "__fish_murk_using_subcommand exec" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "plan" -d 'Emit schema-only context safe to paste into an AI agent prompt (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "exec" -d 'Run a command with strict agent-safe defaults (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "grant" -d 'Mint a scoped ephemeral key that can read only the named secrets (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "init" -d 'Mint a scoped grant and print how to run the agent safely (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "ls" -d 'List active agent grants and their TTLs (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "check" -d 'Report which credentials this process can reach, without printing key material (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "revoke" -d 'Revoke an agent grant (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "connect" -d 'Add `murk mcp` to an AI client\'s MCP config and mint a scoped grant for it (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "disconnect" -d 'Remove murk\'s entry from an AI editor\'s MCP config (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and not __fish_seen_subcommand_from plan exec grant init ls check revoke connect disconnect help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from plan" -l tag -d 'Filter by tag (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from plan" -s o -l output -d 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from plan" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from plan" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from plan" -l json -d 'Output as JSON'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from plan" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from exec" -l only -d 'Inject only these secrets (repeatable, required)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from exec" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from exec" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from exec" -l allow-operator-key -d 'Decrypt with a key that is not an agent grant: a full recipient\'s MURK_KEY or MURK_KEY_FILE, such as your own. Without this, agent exec needs an agent grant key'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from exec" -l allow-reserved -d 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from exec" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l name -d 'Grant name (used to revoke it later)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l only -d 'Secrets this grant can read (repeatable, required)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l ttl -d 'Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l out -d 'Where to write the agent key: a path, or `-` for stdout' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l renew -d 'Replace the grant with this name: revoke its key, mint a fresh one. Without this, murk refuses a name that still has a grant record, and an expired grant keeps its record until the next vault write'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -l force -d 'Replace a file already at --out (refused by default)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from grant" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l name -d 'Grant name (used to revoke it later)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l only -d 'Secrets the agent can read (repeatable, required)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l allow-tag -d 'Set the agent allow-list to these tags before granting (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l ttl -d 'Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l out -d 'Where to write the agent key: a path, or `-` for stdout' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -l force -d 'Replace a file already at --out (refused by default)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from init" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from ls" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from ls" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from ls" -l json -d 'Output as JSON'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from ls" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from check" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from check" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from check" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from revoke" -l values-from -d 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from revoke" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from revoke" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from revoke" -l rotate -d 'Rotate the secrets the grant could read, in the same run. murk stores a new value for each. It does not rotate them at the provider'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from revoke" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -l only -d 'Secrets the agent may read (repeatable, required)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -l allow-tag -d 'Set the agent allow-list to these tags before granting (repeatable)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -l ttl -d 'Grant time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -l name -d 'Grant name (used to disconnect/revoke it later)' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -l allow-exec -d 'Also enable the `murk_exec` tool in the MCP server (writes `--allow-exec` into the client config)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from connect" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from disconnect" -l name -d 'Grant name to revoke with --rotate' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from disconnect" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from disconnect" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from disconnect" -l rotate -d 'Revoke the grant and rotate the secrets it could read'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from disconnect" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "plan" -d 'Emit schema-only context safe to paste into an AI agent prompt (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "exec" -d 'Run a command with strict agent-safe defaults (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "grant" -d 'Mint a scoped ephemeral key that can read only the named secrets (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "init" -d 'Mint a scoped grant and print how to run the agent safely (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "ls" -d 'List active agent grants and their TTLs (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "check" -d 'Report which credentials this process can reach, without printing key material (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "revoke" -d 'Revoke an agent grant (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "connect" -d 'Add `murk mcp` to an AI client\'s MCP config and mint a scoped grant for it (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "disconnect" -d 'Remove murk\'s entry from an AI editor\'s MCP config (experimental)'
complete -c murk -n "__fish_murk_using_subcommand agent; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand mcp" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand mcp" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand mcp" -l allow-exec -d 'Enable the murk_exec tool, which runs commands with the grant\'s secrets injected'
complete -c murk -n "__fish_murk_using_subcommand mcp" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand policy; and not __fish_seen_subcommand_from show set clear help" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and not __fish_seen_subcommand_from show set clear help" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand policy; and not __fish_seen_subcommand_from show set clear help" -f -a "show" -d 'Show the agent access policy (works without a key)'
complete -c murk -n "__fish_murk_using_subcommand policy; and not __fish_seen_subcommand_from show set clear help" -f -a "set" -d 'Set the agent allow-list: agents may only receive secrets carrying one of these tags'
complete -c murk -n "__fish_murk_using_subcommand policy; and not __fish_seen_subcommand_from show set clear help" -f -a "clear" -d 'Remove the policy. Agent mode becomes unrestricted again'
complete -c murk -n "__fish_murk_using_subcommand policy; and not __fish_seen_subcommand_from show set clear help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from show" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from show" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from show" -l json -d 'Output as JSON'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from show" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from set" -l allow-tag -d 'Tag agents are allowed to receive (repeatable, required)' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from set" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from set" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from set" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from clear" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from clear" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from clear" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "show" -d 'Show the agent access policy (works without a key)'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "set" -d 'Set the agent allow-list: agents may only receive secrets carrying one of these tags'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "clear" -d 'Remove the policy. Agent mode becomes unrestricted again'
complete -c murk -n "__fish_murk_using_subcommand policy; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -l json -d 'Output the recipient list as JSON'
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -f -a "authorize" -d 'Add a recipient to the vault'
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -f -a "revoke" -d 'Remove a recipient from the vault'
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -f -a "migrate" -d 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)'
complete -c murk -n "__fish_murk_using_subcommand circle; and not __fish_seen_subcommand_from authorize revoke migrate help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l name -d 'Display name for this recipient' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l group -d 'Also add the new recipient to this group (experimental)' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l pair -d 'Post-quantum vaults: the pair you checked with the new member out of band' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l bundle -d 'Post-quantum vaults: the new member\'s key bundle from a file (`-` for stdin), compared with the one given' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l force -d 'Accept changed GitHub keys. Without it, authorize stops when a user\'s keys differ from the pinned set'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l allow-ssh-rsa -d 'Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -l yes -d 'Post-quantum vaults: do not ask to compare the bundle\'s pair with the new member; the pair stays unverified'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from authorize" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l values-from -d 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l delete-groups -d 'Post-quantum vaults: delete this group, which holds the revoked member and which you cannot give a new key, with its values (repeat for more groups)' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l rotate -d 'Rotate the secrets they had access to in the same session'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l force -d 'Revoke every key of a multi-key GitHub user without confirmation'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l allow-orphan -d 'Revoke even if a group that holds values is left with no member who is a recipient'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -l yes -d 'Post-quantum vaults: do not ask before deleting the groups --delete-groups names. 3.x vaults: while a move to post-quantum keys is under way, do not ask before deleting the revoked member\'s private values'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from revoke" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l to-key -d 'Your post-quantum key (AGE-SECRET-KEY-PQ-1…). When FILE does not exist, murk makes a new key there and shows its recovery phrase' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l delete-groups -d 'With --finish, delete this group and its values instead of staging it (repeat for more groups)' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l drop-private -d 'With --finish, drop the private values of this member instead of waiting for them to stage them: the group or shared value then applies (repeat for more members)' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l pair -d 'A member\'s new pair you checked out of band: the recipient fingerprint and the signer fingerprint of the key they handed over to. Lets you stage a group, or switch, for a handover this machine cannot prove. Repeat it for each member' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l replace -d 'Replace your handover statement with one to the key in FILE'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l finish -d 'Switch the vault to post-quantum keys, signed with the key in FILE, which must be the key you handed over to. Needs every member to have handed over and every group and private value to be staged, and the vault committed in git'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l resume -d 'With --finish, write back the switch this machine kept, after it was lost before its commit'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l status -d 'Show which members have handed over and what is missing. Writes nothing'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -l yes -d 'Do not ask before handing over, staging or switching. Needed under MURK_STRICT and without a terminal; it never confirms a member\'s pair'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from migrate" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from help" -f -a "authorize" -d 'Add a recipient to the vault'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from help" -f -a "revoke" -d 'Remove a recipient from the vault'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from help" -f -a "migrate" -d 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)'
complete -c murk -n "__fish_murk_using_subcommand circle; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand authorize" -l name -d 'Display name for this recipient' -r
complete -c murk -n "__fish_murk_using_subcommand authorize" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand authorize" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand authorize" -l force -d 'Accept changed GitHub keys. Without it, authorize stops when a user\'s keys differ from the pinned set'
complete -c murk -n "__fish_murk_using_subcommand authorize" -l allow-ssh-rsa -d 'Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519'
complete -c murk -n "__fish_murk_using_subcommand authorize" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand revoke" -l values-from -d 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)' -r
complete -c murk -n "__fish_murk_using_subcommand revoke" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand revoke" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand revoke" -l rotate -d 'Rotate the secrets they had access to in the same session'
complete -c murk -n "__fish_murk_using_subcommand revoke" -l force -d 'Revoke every key of a multi-key GitHub user without confirmation'
complete -c murk -n "__fish_murk_using_subcommand revoke" -l allow-orphan -d 'Revoke even if a group that holds values is left with no member who is a recipient'
complete -c murk -n "__fish_murk_using_subcommand revoke" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -f -a "create" -d 'Create a new recipient group (you become its first member)'
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -f -a "ls" -d 'List groups and their members'
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -f -a "add" -d 'Add a member to a group'
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -f -a "rm" -d 'Remove a member from a group, or delete the group entirely'
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -f -a "confirm" -d 'Post-quantum vaults: check each member\'s pair out of band and publish the pairs you confirm'
complete -c murk -n "__fish_murk_using_subcommand group; and not __fish_seen_subcommand_from create ls add rm confirm help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from create" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from create" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from create" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from ls" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from ls" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from ls" -l json -d 'Output as JSON'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from ls" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from add" -l member -d 'Recipient pubkey or display name to add. In a 3.x vault, GitHub display names ignore case and must match one key' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from add" -l pair -d 'Post-quantum vaults: the member\'s pair you checked out of band' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from add" -l bundle -d 'Post-quantum vaults: the member\'s key bundle from a file (`-` for stdin), the source of their signing key' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from add" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from add" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from add" -l yes -d 'Post-quantum vaults: do not ask to compare the member\'s pair; a pair held on another member\'s word stays as it was'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from add" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from rm" -l member -d 'Recipient pubkey or display name to remove (omit to delete the group). In a 3.x vault, GitHub display names ignore case and must match one key' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from rm" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from rm" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from rm" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from confirm" -l pair -d 'The pair of one member, checked out of band' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from confirm" -l bundle -d 'One member\'s key bundle from a file (`-` for stdin)' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from confirm" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from confirm" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from confirm" -l yes -d 'Do not ask: confirms nothing a terminal comparison or --pair does not'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from confirm" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from help" -f -a "create" -d 'Create a new recipient group (you become its first member)'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from help" -f -a "ls" -d 'List groups and their members'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from help" -f -a "add" -d 'Add a member to a group'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from help" -f -a "rm" -d 'Remove a member from a group, or delete the group entirely'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from help" -f -a "confirm" -d 'Post-quantum vaults: check each member\'s pair out of band and publish the pairs you confirm'
complete -c murk -n "__fish_murk_using_subcommand group; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand salvage" -l pair -d 'The signer\'s pair you checked out of band' -r
complete -c murk -n "__fish_murk_using_subcommand salvage" -l bundle -d 'The signer\'s key bundle from a file (`-` for stdin), compared at the terminal' -r
complete -c murk -n "__fish_murk_using_subcommand salvage" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand salvage" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand salvage" -l json -d 'Output JSON on stdout; the review stays on the terminal'
complete -c murk -n "__fish_murk_using_subcommand salvage" -l unattributed -d 'Check only the revision\'s integrity, not who signed it: every value is marked owed rotation'
complete -c murk -n "__fish_murk_using_subcommand salvage" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand verify" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand verify" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand verify" -l signature-only -d 'Check only the vault signature, with no key'
complete -c murk -n "__fish_murk_using_subcommand verify" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand trust" -l re-add -d 'Trust a key this machine recorded as removed from the vault, or holds as a revoked agent grant, again. In 4.0, give the full recipient fingerprint (SHA256:…) or public key. In recovery, give the full fingerprint, or the legacy key this machine\'s move record maps. A 3.x vault also accepts a name: GitHub display names ignore case, and if the name matches more than one recorded removal or revoked grant key, use a public key. Repeat for each key. A vault signed by or listing a removed key, or holding a revoked grant, is never trusted without it' -r
complete -c murk -n "__fish_murk_using_subcommand trust" -l shares-identity-with -d 'Another vault file in this checkout with the same vault id. murk cannot tell two files with one vault id apart, and refuses such a vault. Review both files, then name the other file here: this machine trusts the vault at --vault and refuses the other path from then on' -r
complete -c murk -n "__fish_murk_using_subcommand trust" -l unverify -d 'Post-quantum vaults: clear the verified flag of the pair this machine records for this recipient fingerprint, after a comparison at a terminal. Takes no other flag' -r
complete -c murk -n "__fish_murk_using_subcommand trust" -l forget-branch -d 'Post-quantum vaults: forget what this machine recorded for this branch (its mark, and the groups, epochs, members and value record kept at the mark), to make room in a trust file that grew too large. Asks at a terminal first; never under --yes, in agent context or under MURK_STRICT. The checked-out branch is refused. Takes no other flag but --vault' -r
complete -c murk -n "__fish_murk_using_subcommand trust" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand trust" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand trust" -l yes -d 'Accept without asking, for scripts. Review the vault first'
complete -c murk -n "__fish_murk_using_subcommand trust" -l print-key -d 'Print your own trusted-signer entry (for MURK_TRUSTED_SIGNERS), in the form of the vault: in a 3.x vault also the signing-key fingerprint (for teammates to confirm). Then exit'
complete -c murk -n "__fish_murk_using_subcommand trust" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand doctor" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand doctor" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand doctor" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand scan" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand scan" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand scan" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand diff" -l vault -d 'Vault filename' -r
complete -c murk -n "__fish_murk_using_subcommand diff" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand diff" -l show-values -d 'Show actual values (not just secret names)'
complete -c murk -n "__fish_murk_using_subcommand diff" -l json -d 'Output JSON: {"secrets": [...], "changes": [...]} (values only with --show-values)'
complete -c murk -n "__fish_murk_using_subcommand diff" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand setup-merge-driver" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand setup-merge-driver" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand merge-driver" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand merge-driver" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand completion; and not __fish_seen_subcommand_from generate install help" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand completion; and not __fish_seen_subcommand_from generate install help" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand completion; and not __fish_seen_subcommand_from generate install help" -f -a "generate" -d 'Print completions to stdout'
complete -c murk -n "__fish_murk_using_subcommand completion; and not __fish_seen_subcommand_from generate install help" -f -a "install" -d 'Install completions under your home directory'
complete -c murk -n "__fish_murk_using_subcommand completion; and not __fish_seen_subcommand_from generate install help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand completion; and __fish_seen_subcommand_from generate" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand completion; and __fish_seen_subcommand_from generate" -s h -l help -d 'Print help'
complete -c murk -n "__fish_murk_using_subcommand completion; and __fish_seen_subcommand_from install" -l retiring-key -d 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault' -r
complete -c murk -n "__fish_murk_using_subcommand completion; and __fish_seen_subcommand_from install" -s h -l help -d 'Print help (see more with \'--help\')'
complete -c murk -n "__fish_murk_using_subcommand completion; and __fish_seen_subcommand_from help" -f -a "generate" -d 'Print completions to stdout'
complete -c murk -n "__fish_murk_using_subcommand completion; and __fish_seen_subcommand_from help" -f -a "install" -d 'Install completions under your home directory'
complete -c murk -n "__fish_murk_using_subcommand completion; and __fish_seen_subcommand_from help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "init" -d 'Initialize a vault or reuse its existing key'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "env" -d 'Write a .envrc for direnv integration'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "restore" -d 'Print the key encoded by a BIP39 recovery phrase (saves nothing)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "recover" -d 'Print the BIP39 recovery phrase for your age key'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "add" -d 'Add or update a secret'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "generate" -d 'Generate a random secret and store it'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "rotate" -d 'Rotate secrets with new values'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "rm" -d 'Remove a secret'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "get" -d 'Get a single decrypted value'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "edit" -d 'Edit secrets in $EDITOR (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "ls" -d 'List all secret names'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "export" -d 'Export all secrets as shell export statements'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "import" -d 'Import secrets from a .env file'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "describe" -d 'Set a secret\'s description, example, tags and rotation or expiry policy'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "info" -d 'Show public schema and key info'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "skeleton" -d 'Export schema-only vault with no secrets or recipients'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "exec" -d 'Run a command with secrets injected as environment variables'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "agent" -d 'Give AI agents scoped, time-limited access to secrets (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "mcp" -d 'Run an MCP (Model Context Protocol) stdio server for AI agents (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "policy" -d 'Manage the agent access policy (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "circle" -d 'Manage recipients'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "authorize" -d 'Add a recipient to the vault'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "revoke" -d 'Remove a recipient from the vault'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "group" -d 'Manage recipient groups (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "salvage" -d 'Post-quantum vaults: show the values of a revision from before a revoke, which this machine refuses to load'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "verify" -d 'Verify vault integrity without exporting secrets'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "trust" -d 'Review who signed the vault and what changed, then trust it on this machine'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "doctor" -d 'Check the surrounding repo for hygiene issues'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "scan" -d 'Scan files for leaked secret values'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "diff" -d 'Show secret and access changes vs a git ref (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "setup-merge-driver" -d 'Configure git to use murk\'s merge driver for vault files named `*.murk` or `.murk.*` (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "merge-driver" -d 'Git merge driver for .murk vault files (called by git, experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "completion" -d 'Generate or install shell completions'
complete -c murk -n "__fish_murk_using_subcommand help; and not __fish_seen_subcommand_from init env restore recover add generate rotate rm get edit ls export import describe info skeleton exec agent mcp policy circle authorize revoke group salvage verify trust doctor scan diff setup-merge-driver merge-driver completion help" -f -a "help" -d 'Print this message or the help of the given subcommand(s)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "plan" -d 'Emit schema-only context safe to paste into an AI agent prompt (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "exec" -d 'Run a command with strict agent-safe defaults (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "grant" -d 'Mint a scoped ephemeral key that can read only the named secrets (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "init" -d 'Mint a scoped grant and print how to run the agent safely (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "ls" -d 'List active agent grants and their TTLs (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "check" -d 'Report which credentials this process can reach, without printing key material (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "revoke" -d 'Revoke an agent grant (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "connect" -d 'Add `murk mcp` to an AI client\'s MCP config and mint a scoped grant for it (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from agent" -f -a "disconnect" -d 'Remove murk\'s entry from an AI editor\'s MCP config (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "show" -d 'Show the agent access policy (works without a key)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "set" -d 'Set the agent allow-list: agents may only receive secrets carrying one of these tags'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from policy" -f -a "clear" -d 'Remove the policy. Agent mode becomes unrestricted again'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from circle" -f -a "authorize" -d 'Add a recipient to the vault'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from circle" -f -a "revoke" -d 'Remove a recipient from the vault'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from circle" -f -a "migrate" -d 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from group" -f -a "create" -d 'Create a new recipient group (you become its first member)'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from group" -f -a "ls" -d 'List groups and their members'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from group" -f -a "add" -d 'Add a member to a group'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from group" -f -a "rm" -d 'Remove a member from a group, or delete the group entirely'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from group" -f -a "confirm" -d 'Post-quantum vaults: check each member\'s pair out of band and publish the pairs you confirm'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from completion" -f -a "generate" -d 'Print completions to stdout'
complete -c murk -n "__fish_murk_using_subcommand help; and __fish_seen_subcommand_from completion" -f -a "install" -d 'Install completions under your home directory'
