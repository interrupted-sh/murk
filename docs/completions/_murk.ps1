
using namespace System.Management.Automation
using namespace System.Management.Automation.Language

Register-ArgumentCompleter -Native -CommandName 'murk' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commandElements = $commandAst.CommandElements
    $command = @(
        'murk'
        for ($i = 1; $i -lt $commandElements.Count; $i++) {
            $element = $commandElements[$i]
            if ($element -isnot [StringConstantExpressionAst] -or
                $element.StringConstantType -ne [StringConstantType]::BareWord -or
                $element.Value.StartsWith('-') -or
                $element.Value -eq $wordToComplete) {
                break
        }
        $element.Value
    }) -join ';'

    $completions = @(switch ($command) {
        'murk' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('init', 'init', [CompletionResultType]::ParameterValue, 'Initialize a vault or reuse its existing key')
            [CompletionResult]::new('env', 'env', [CompletionResultType]::ParameterValue, 'Write a .envrc for direnv integration')
            [CompletionResult]::new('restore', 'restore', [CompletionResultType]::ParameterValue, 'Print the key encoded by a BIP39 recovery phrase (saves nothing)')
            [CompletionResult]::new('recover', 'recover', [CompletionResultType]::ParameterValue, 'Print the BIP39 recovery phrase for your age key')
            [CompletionResult]::new('add', 'add', [CompletionResultType]::ParameterValue, 'Add or update a secret')
            [CompletionResult]::new('generate', 'generate', [CompletionResultType]::ParameterValue, 'Generate a random secret and store it')
            [CompletionResult]::new('rotate', 'rotate', [CompletionResultType]::ParameterValue, 'Rotate secrets with new values')
            [CompletionResult]::new('rm', 'rm', [CompletionResultType]::ParameterValue, 'Remove a secret')
            [CompletionResult]::new('get', 'get', [CompletionResultType]::ParameterValue, 'Get a single decrypted value')
            [CompletionResult]::new('edit', 'edit', [CompletionResultType]::ParameterValue, 'Edit secrets in $EDITOR (experimental)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List all secret names')
            [CompletionResult]::new('export', 'export', [CompletionResultType]::ParameterValue, 'Export all secrets as shell export statements')
            [CompletionResult]::new('import', 'import', [CompletionResultType]::ParameterValue, 'Import secrets from a .env file')
            [CompletionResult]::new('describe', 'describe', [CompletionResultType]::ParameterValue, 'Set a secret''s description, example, tags and rotation or expiry policy')
            [CompletionResult]::new('info', 'info', [CompletionResultType]::ParameterValue, 'Show public schema and key info')
            [CompletionResult]::new('skeleton', 'skeleton', [CompletionResultType]::ParameterValue, 'Export schema-only vault with no secrets or recipients')
            [CompletionResult]::new('exec', 'exec', [CompletionResultType]::ParameterValue, 'Run a command with secrets injected as environment variables')
            [CompletionResult]::new('agent', 'agent', [CompletionResultType]::ParameterValue, 'Give AI agents scoped, time-limited access to secrets (experimental)')
            [CompletionResult]::new('mcp', 'mcp', [CompletionResultType]::ParameterValue, 'Run an MCP (Model Context Protocol) stdio server for AI agents (experimental)')
            [CompletionResult]::new('policy', 'policy', [CompletionResultType]::ParameterValue, 'Manage the agent access policy (experimental)')
            [CompletionResult]::new('circle', 'circle', [CompletionResultType]::ParameterValue, 'Manage recipients')
            [CompletionResult]::new('authorize', 'authorize', [CompletionResultType]::ParameterValue, 'Add a recipient to the vault')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Remove a recipient from the vault')
            [CompletionResult]::new('group', 'group', [CompletionResultType]::ParameterValue, 'Manage recipient groups (experimental)')
            [CompletionResult]::new('salvage', 'salvage', [CompletionResultType]::ParameterValue, 'Post-quantum vaults: show the values of a revision from before a revoke, which this machine refuses to load')
            [CompletionResult]::new('verify', 'verify', [CompletionResultType]::ParameterValue, 'Verify vault integrity without exporting secrets')
            [CompletionResult]::new('trust', 'trust', [CompletionResultType]::ParameterValue, 'Review who signed the vault and what changed, then trust it on this machine')
            [CompletionResult]::new('doctor', 'doctor', [CompletionResultType]::ParameterValue, 'Check the surrounding repo for hygiene issues')
            [CompletionResult]::new('scan', 'scan', [CompletionResultType]::ParameterValue, 'Scan files for leaked secret values')
            [CompletionResult]::new('diff', 'diff', [CompletionResultType]::ParameterValue, 'Show secret and access changes vs a git ref (experimental)')
            [CompletionResult]::new('setup-merge-driver', 'setup-merge-driver', [CompletionResultType]::ParameterValue, 'Configure git to use murk''s merge driver for vault files named `*.murk` or `.murk.*` (experimental)')
            [CompletionResult]::new('merge-driver', 'merge-driver', [CompletionResultType]::ParameterValue, 'Git merge driver for .murk vault files (called by git, experimental)')
            [CompletionResult]::new('completion', 'completion', [CompletionResultType]::ParameterValue, 'Generate or install shell completions')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;init' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--re-add', '--re-add', [CompletionResultType]::ParameterName, 'With --from-copy: keep a key this machine recorded as removed from the old vault in the new vault (repeatable). Give the full recipient fingerprint (SHA256:…) or public key, not a name')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--reuse-key', '--reuse-key', [CompletionResultType]::ParameterName, 'When another vault in this directory already has a key stored on this machine, use the key that MURK_KEY or MURK_KEY_FILE names for this vault, without asking. With neither set, stop instead of making a new key')
            [CompletionResult]::new('--separate-key', '--separate-key', [CompletionResultType]::ParameterName, 'Make a new key for this vault, without asking, also when MURK_KEY or MURK_KEY_FILE names a key. A key already stored for this vault on this machine is kept: init makes no second one')
            [CompletionResult]::new('--pq', '--pq', [CompletionResultType]::ParameterName, 'Make or reuse a post-quantum key, and in a directory with no vault make a post-quantum vault (format 4.0). Prints the key bundle a member authorizes you with')
            [CompletionResult]::new('--from-copy', '--from-copy', [CompletionResultType]::ParameterName, 'With --pq: give the post-quantum vault at --vault, a copy that carries the id of a vault this machine already knows, its own new id, after a review at the terminal. Its values are carried; other members'' private values and every agent grant are not')
            [CompletionResult]::new('--yes', '--yes', [CompletionResultType]::ParameterName, 'With --from-copy: refused, as the copy needs a review at the terminal')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;env' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;restore' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename, for the restored-identity recipient check')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;recover' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;add' {
            [CompletionResult]::new('--desc', '--desc', [CompletionResultType]::ParameterName, 'Description of the secret')
            [CompletionResult]::new('--example', '--example', [CompletionResultType]::ParameterName, 'Example value')
            [CompletionResult]::new('--group', '--group', [CompletionResultType]::ParameterName, 'Who can read the secret: `everyone`, `me` (a private value for you only) or a group name (experimental). Omit it to keep an existing secret''s tier. A new secret is shared with everyone')
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Tag for grouping (repeatable)')
            [CompletionResult]::new('--salvaged-from', '--salvaged-from', [CompletionResultType]::ParameterName, 'Post-quantum vaults: add a value again that `murk salvage` marked owed rotation in this commit (the full commit id it printed). The entry keeps its `revoked_at` mark. Needs --group with the value''s audience in that commit')
            [CompletionResult]::new('--pair', '--pair', [CompletionResultType]::ParameterName, 'With --salvaged-from: the signer''s pair you checked out of band')
            [CompletionResult]::new('--bundle', '--bundle', [CompletionResultType]::ParameterName, 'With --salvaged-from: the signer''s key bundle from a file, compared at the terminal (not `-`: the value is read from stdin)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--scoped', '--scoped', [CompletionResultType]::ParameterName, 'Deprecated alias for `--group me`')
            [CompletionResult]::new('--rotated', '--rotated', [CompletionResultType]::ParameterName, 'Post-quantum vaults: state that this value was rotated at its source, which clears the key''s `revoked_at` mark (a plain write keeps it)')
            [CompletionResult]::new('--unattributed', '--unattributed', [CompletionResultType]::ParameterName, 'With --salvaged-from: check only the revision''s integrity, not its signer')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;generate' {
            [CompletionResult]::new('--length', '--length', [CompletionResultType]::ParameterName, 'Length in bytes')
            [CompletionResult]::new('--desc', '--desc', [CompletionResultType]::ParameterName, 'Description of the secret')
            [CompletionResult]::new('--example', '--example', [CompletionResultType]::ParameterName, 'Example value')
            [CompletionResult]::new('--group', '--group', [CompletionResultType]::ParameterName, 'Who can read the secret: `everyone`, `me` (a private value for you only) or a group name (experimental). Omit it to keep an existing secret''s tier. A new secret is shared with everyone')
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Tag for grouping (repeatable)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--hex', '--hex', [CompletionResultType]::ParameterName, 'Encode the value as hex instead of URL-safe base64')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;rotate' {
            [CompletionResult]::new('--length', '--length', [CompletionResultType]::ParameterName, 'Length in bytes for generated values')
            [CompletionResult]::new('--values-from', '--values-from', [CompletionResultType]::ParameterName, 'Read new values from a dotenv file of KEY=value lines (`-` for stdin), matched by secret name')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--all', '--all', [CompletionResultType]::ParameterName, 'Rotate all secrets in the vault')
            [CompletionResult]::new('--generate', '--generate', [CompletionResultType]::ParameterName, 'Generate random values instead of prompting (refused with `--all`)')
            [CompletionResult]::new('--hex', '--hex', [CompletionResultType]::ParameterName, 'Encode generated values as hex instead of URL-safe base64')
            [CompletionResult]::new('--list', '--list', [CompletionResultType]::ParameterName, 'List the secrets that need rotation instead of rotating (exits 1 if any do)')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Print the listing as a JSON object with `verified` and `issues`. Rotation findings alone do not make this form fail')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;rm' {
            [CompletionResult]::new('--group', '--group', [CompletionResultType]::ParameterName, 'Remove only the value held by this group, which must have no member who is a recipient')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;get' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;edit' {
            [CompletionResult]::new('--group', '--group', [CompletionResultType]::ParameterName, 'Edit this group''s values instead of shared secrets. `me` means your private values. A group name is experimental')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--scoped', '--scoped', [CompletionResultType]::ParameterName, 'Deprecated alias for `--group me`. Edits your private values instead of shared secrets')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;ls' {
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Filter by tag (repeatable)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output as JSON')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;export' {
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Filter by tag (repeatable)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output as JSON')
            [CompletionResult]::new('--allow-reserved', '--allow-reserved', [CompletionResultType]::ParameterName, 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;import' {
            [CompletionResult]::new('--group', '--group', [CompletionResultType]::ParameterName, 'Who can read the imported secrets: `everyone`, `me` (private values for you only) or a group name (experimental). Omit it to keep each existing secret''s tier. New secrets are shared with everyone')
            [CompletionResult]::new('--example', '--example', [CompletionResultType]::ParameterName, 'Example value applied to every imported secret')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--force', '--force', [CompletionResultType]::ParameterName, 'Overwrite existing secrets. Without it, import stops if any secret already exists')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;describe' {
            [CompletionResult]::new('--example', '--example', [CompletionResultType]::ParameterName, 'Example value. Omitting it clears the current example')
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Tag for grouping (repeatable, replaces existing tags)')
            [CompletionResult]::new('--rotate-every', '--rotate-every', [CompletionResultType]::ParameterName, 'Rotation interval, e.g. `90d` or `90` (days). `never` clears it')
            [CompletionResult]::new('--expires', '--expires', [CompletionResultType]::ParameterName, 'Hard expiry date, e.g. `2026-09-01`. `never` clears it')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;info' {
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Filter by tag (repeatable)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output as JSON')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;skeleton' {
            [CompletionResult]::new('-o', '-o', [CompletionResultType]::ParameterName, 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout')
            [CompletionResult]::new('--output', '--output', [CompletionResultType]::ParameterName, 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;exec' {
            [CompletionResult]::new('--only', '--only', [CompletionResultType]::ParameterName, 'Inject only these secrets (repeatable)')
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Filter by tag (repeatable)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--clean-env', '--clean-env', [CompletionResultType]::ParameterName, 'Start the command with only the injected secrets plus PATH, HOME and TERM on Unix')
            [CompletionResult]::new('--allow-reserved', '--allow-reserved', [CompletionResultType]::ParameterName, 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;agent' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('plan', 'plan', [CompletionResultType]::ParameterValue, 'Emit schema-only context safe to paste into an AI agent prompt (experimental)')
            [CompletionResult]::new('exec', 'exec', [CompletionResultType]::ParameterValue, 'Run a command with strict agent-safe defaults (experimental)')
            [CompletionResult]::new('grant', 'grant', [CompletionResultType]::ParameterValue, 'Mint a scoped ephemeral key that can read only the named secrets (experimental)')
            [CompletionResult]::new('init', 'init', [CompletionResultType]::ParameterValue, 'Mint a scoped grant and print how to run the agent safely (experimental)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List active agent grants and their TTLs (experimental)')
            [CompletionResult]::new('check', 'check', [CompletionResultType]::ParameterValue, 'Report which credentials this process can reach, without printing key material (experimental)')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Revoke an agent grant (experimental)')
            [CompletionResult]::new('connect', 'connect', [CompletionResultType]::ParameterValue, 'Add `murk mcp` to an AI client''s MCP config and mint a scoped grant for it (experimental)')
            [CompletionResult]::new('disconnect', 'disconnect', [CompletionResultType]::ParameterValue, 'Remove murk''s entry from an AI editor''s MCP config (experimental)')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;agent;plan' {
            [CompletionResult]::new('--tag', '--tag', [CompletionResultType]::ParameterName, 'Filter by tag (repeatable)')
            [CompletionResult]::new('-o', '-o', [CompletionResultType]::ParameterName, 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout')
            [CompletionResult]::new('--output', '--output', [CompletionResultType]::ParameterName, 'New output file. murk refuses a path that already exists. Without this option, murk prints to stdout')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output as JSON')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;agent;exec' {
            [CompletionResult]::new('--only', '--only', [CompletionResultType]::ParameterName, 'Inject only these secrets (repeatable, required)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--allow-operator-key', '--allow-operator-key', [CompletionResultType]::ParameterName, 'Decrypt with a key that is not an agent grant: a full recipient''s MURK_KEY or MURK_KEY_FILE, such as your own. Without this, agent exec needs an agent grant key')
            [CompletionResult]::new('--allow-reserved', '--allow-reserved', [CompletionResultType]::ParameterName, 'Allow secrets named like loader, shell or tool variables (PATH, LD_*, GIT_*, MURK_*, ...)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;agent;grant' {
            [CompletionResult]::new('--name', '--name', [CompletionResultType]::ParameterName, 'Grant name (used to revoke it later)')
            [CompletionResult]::new('--only', '--only', [CompletionResultType]::ParameterName, 'Secrets this grant can read (repeatable, required)')
            [CompletionResult]::new('--ttl', '--ttl', [CompletionResultType]::ParameterName, 'Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry')
            [CompletionResult]::new('--out', '--out', [CompletionResultType]::ParameterName, 'Where to write the agent key: a path, or `-` for stdout')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--renew', '--renew', [CompletionResultType]::ParameterName, 'Replace the grant with this name: revoke its key, mint a fresh one. Without this, murk refuses a name that still has a grant record, and an expired grant keeps its record until the next vault write')
            [CompletionResult]::new('--force', '--force', [CompletionResultType]::ParameterName, 'Replace a file already at --out (refused by default)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;agent;init' {
            [CompletionResult]::new('--name', '--name', [CompletionResultType]::ParameterName, 'Grant name (used to revoke it later)')
            [CompletionResult]::new('--only', '--only', [CompletionResultType]::ParameterName, 'Secrets the agent can read (repeatable, required)')
            [CompletionResult]::new('--allow-tag', '--allow-tag', [CompletionResultType]::ParameterName, 'Set the agent allow-list to these tags before granting (repeatable)')
            [CompletionResult]::new('--ttl', '--ttl', [CompletionResultType]::ParameterName, 'Time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry')
            [CompletionResult]::new('--out', '--out', [CompletionResultType]::ParameterName, 'Where to write the agent key: a path, or `-` for stdout')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--force', '--force', [CompletionResultType]::ParameterName, 'Replace a file already at --out (refused by default)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;agent;ls' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output as JSON')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;agent;check' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;agent;revoke' {
            [CompletionResult]::new('--values-from', '--values-from', [CompletionResultType]::ParameterName, 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--rotate', '--rotate', [CompletionResultType]::ParameterName, 'Rotate the secrets the grant could read, in the same run. murk stores a new value for each. It does not rotate them at the provider')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;agent;connect' {
            [CompletionResult]::new('--only', '--only', [CompletionResultType]::ParameterName, 'Secrets the agent may read (repeatable, required)')
            [CompletionResult]::new('--allow-tag', '--allow-tag', [CompletionResultType]::ParameterName, 'Set the agent allow-list to these tags before granting (repeatable)')
            [CompletionResult]::new('--ttl', '--ttl', [CompletionResultType]::ParameterName, 'Grant time to live, e.g. 30m, 2h or 7d, up to 365d. Reads fail closed after expiry')
            [CompletionResult]::new('--name', '--name', [CompletionResultType]::ParameterName, 'Grant name (used to disconnect/revoke it later)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--allow-exec', '--allow-exec', [CompletionResultType]::ParameterName, 'Also enable the `murk_exec` tool in the MCP server (writes `--allow-exec` into the client config)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;agent;disconnect' {
            [CompletionResult]::new('--name', '--name', [CompletionResultType]::ParameterName, 'Grant name to revoke with --rotate')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--rotate', '--rotate', [CompletionResultType]::ParameterName, 'Revoke the grant and rotate the secrets it could read')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;agent;help' {
            [CompletionResult]::new('plan', 'plan', [CompletionResultType]::ParameterValue, 'Emit schema-only context safe to paste into an AI agent prompt (experimental)')
            [CompletionResult]::new('exec', 'exec', [CompletionResultType]::ParameterValue, 'Run a command with strict agent-safe defaults (experimental)')
            [CompletionResult]::new('grant', 'grant', [CompletionResultType]::ParameterValue, 'Mint a scoped ephemeral key that can read only the named secrets (experimental)')
            [CompletionResult]::new('init', 'init', [CompletionResultType]::ParameterValue, 'Mint a scoped grant and print how to run the agent safely (experimental)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List active agent grants and their TTLs (experimental)')
            [CompletionResult]::new('check', 'check', [CompletionResultType]::ParameterValue, 'Report which credentials this process can reach, without printing key material (experimental)')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Revoke an agent grant (experimental)')
            [CompletionResult]::new('connect', 'connect', [CompletionResultType]::ParameterValue, 'Add `murk mcp` to an AI client''s MCP config and mint a scoped grant for it (experimental)')
            [CompletionResult]::new('disconnect', 'disconnect', [CompletionResultType]::ParameterValue, 'Remove murk''s entry from an AI editor''s MCP config (experimental)')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;agent;help;plan' {
            break
        }
        'murk;agent;help;exec' {
            break
        }
        'murk;agent;help;grant' {
            break
        }
        'murk;agent;help;init' {
            break
        }
        'murk;agent;help;ls' {
            break
        }
        'murk;agent;help;check' {
            break
        }
        'murk;agent;help;revoke' {
            break
        }
        'murk;agent;help;connect' {
            break
        }
        'murk;agent;help;disconnect' {
            break
        }
        'murk;agent;help;help' {
            break
        }
        'murk;mcp' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--allow-exec', '--allow-exec', [CompletionResultType]::ParameterName, 'Enable the murk_exec tool, which runs commands with the grant''s secrets injected')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;policy' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('show', 'show', [CompletionResultType]::ParameterValue, 'Show the agent access policy (works without a key)')
            [CompletionResult]::new('set', 'set', [CompletionResultType]::ParameterValue, 'Set the agent allow-list: agents may only receive secrets carrying one of these tags')
            [CompletionResult]::new('clear', 'clear', [CompletionResultType]::ParameterValue, 'Remove the policy. Agent mode becomes unrestricted again')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;policy;show' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output as JSON')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;policy;set' {
            [CompletionResult]::new('--allow-tag', '--allow-tag', [CompletionResultType]::ParameterName, 'Tag agents are allowed to receive (repeatable, required)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;policy;clear' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;policy;help' {
            [CompletionResult]::new('show', 'show', [CompletionResultType]::ParameterValue, 'Show the agent access policy (works without a key)')
            [CompletionResult]::new('set', 'set', [CompletionResultType]::ParameterValue, 'Set the agent allow-list: agents may only receive secrets carrying one of these tags')
            [CompletionResult]::new('clear', 'clear', [CompletionResultType]::ParameterValue, 'Remove the policy. Agent mode becomes unrestricted again')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;policy;help;show' {
            break
        }
        'murk;policy;help;set' {
            break
        }
        'murk;policy;help;clear' {
            break
        }
        'murk;policy;help;help' {
            break
        }
        'murk;circle' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output the recipient list as JSON')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('authorize', 'authorize', [CompletionResultType]::ParameterValue, 'Add a recipient to the vault')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Remove a recipient from the vault')
            [CompletionResult]::new('migrate', 'migrate', [CompletionResultType]::ParameterValue, 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;circle;authorize' {
            [CompletionResult]::new('--name', '--name', [CompletionResultType]::ParameterName, 'Display name for this recipient')
            [CompletionResult]::new('--group', '--group', [CompletionResultType]::ParameterName, 'Also add the new recipient to this group (experimental)')
            [CompletionResult]::new('--pair', '--pair', [CompletionResultType]::ParameterName, 'Post-quantum vaults: the pair you checked with the new member out of band')
            [CompletionResult]::new('--bundle', '--bundle', [CompletionResultType]::ParameterName, 'Post-quantum vaults: the new member''s key bundle from a file (`-` for stdin), compared with the one given')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--force', '--force', [CompletionResultType]::ParameterName, 'Accept changed GitHub keys. Without it, authorize stops when a user''s keys differ from the pinned set')
            [CompletionResult]::new('--allow-ssh-rsa', '--allow-ssh-rsa', [CompletionResultType]::ParameterName, 'Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519')
            [CompletionResult]::new('--yes', '--yes', [CompletionResultType]::ParameterName, 'Post-quantum vaults: do not ask to compare the bundle''s pair with the new member; the pair stays unverified')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;circle;revoke' {
            [CompletionResult]::new('--values-from', '--values-from', [CompletionResultType]::ParameterName, 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)')
            [CompletionResult]::new('--delete-groups', '--delete-groups', [CompletionResultType]::ParameterName, 'Post-quantum vaults: delete this group, which holds the revoked member and which you cannot give a new key, with its values (repeat for more groups)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--rotate', '--rotate', [CompletionResultType]::ParameterName, 'Rotate the secrets they had access to in the same session')
            [CompletionResult]::new('--force', '--force', [CompletionResultType]::ParameterName, 'Revoke every key of a multi-key GitHub user without confirmation')
            [CompletionResult]::new('--allow-orphan', '--allow-orphan', [CompletionResultType]::ParameterName, 'Revoke even if a group that holds values is left with no member who is a recipient')
            [CompletionResult]::new('--yes', '--yes', [CompletionResultType]::ParameterName, 'Post-quantum vaults: do not ask before deleting the groups --delete-groups names. 3.x vaults: while a move to post-quantum keys is under way, do not ask before deleting the revoked member''s private values')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;circle;migrate' {
            [CompletionResult]::new('--to-key', '--to-key', [CompletionResultType]::ParameterName, 'Your post-quantum key (AGE-SECRET-KEY-PQ-1…). When FILE does not exist, murk makes a new key there and shows its recovery phrase')
            [CompletionResult]::new('--delete-groups', '--delete-groups', [CompletionResultType]::ParameterName, 'With --finish, delete this group and its values instead of staging it (repeat for more groups)')
            [CompletionResult]::new('--drop-private', '--drop-private', [CompletionResultType]::ParameterName, 'With --finish, drop the private values of this member instead of waiting for them to stage them: the group or shared value then applies (repeat for more members)')
            [CompletionResult]::new('--pair', '--pair', [CompletionResultType]::ParameterName, 'A member''s new pair you checked out of band: the recipient fingerprint and the signer fingerprint of the key they handed over to. Lets you stage a group, or switch, for a handover this machine cannot prove. Repeat it for each member')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--replace', '--replace', [CompletionResultType]::ParameterName, 'Replace your handover statement with one to the key in FILE')
            [CompletionResult]::new('--finish', '--finish', [CompletionResultType]::ParameterName, 'Switch the vault to post-quantum keys, signed with the key in FILE, which must be the key you handed over to. Needs every member to have handed over and every group and private value to be staged, and the vault committed in git')
            [CompletionResult]::new('--resume', '--resume', [CompletionResultType]::ParameterName, 'With --finish, write back the switch this machine kept, after it was lost before its commit')
            [CompletionResult]::new('--status', '--status', [CompletionResultType]::ParameterName, 'Show which members have handed over and what is missing. Writes nothing')
            [CompletionResult]::new('--yes', '--yes', [CompletionResultType]::ParameterName, 'Do not ask before handing over, staging or switching. Needed under MURK_STRICT and without a terminal; it never confirms a member''s pair')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;circle;help' {
            [CompletionResult]::new('authorize', 'authorize', [CompletionResultType]::ParameterValue, 'Add a recipient to the vault')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Remove a recipient from the vault')
            [CompletionResult]::new('migrate', 'migrate', [CompletionResultType]::ParameterValue, 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;circle;help;authorize' {
            break
        }
        'murk;circle;help;revoke' {
            break
        }
        'murk;circle;help;migrate' {
            break
        }
        'murk;circle;help;help' {
            break
        }
        'murk;authorize' {
            [CompletionResult]::new('--name', '--name', [CompletionResultType]::ParameterName, 'Display name for this recipient')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--force', '--force', [CompletionResultType]::ParameterName, 'Accept changed GitHub keys. Without it, authorize stops when a user''s keys differ from the pinned set')
            [CompletionResult]::new('--allow-ssh-rsa', '--allow-ssh-rsa', [CompletionResultType]::ParameterName, 'Allow ssh-rsa keys. They are refused or skipped by default, so prefer ed25519')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;revoke' {
            [CompletionResult]::new('--values-from', '--values-from', [CompletionResultType]::ParameterName, 'With --rotate, read new values from a dotenv file of KEY=value lines (`-` for stdin)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--rotate', '--rotate', [CompletionResultType]::ParameterName, 'Rotate the secrets they had access to in the same session')
            [CompletionResult]::new('--force', '--force', [CompletionResultType]::ParameterName, 'Revoke every key of a multi-key GitHub user without confirmation')
            [CompletionResult]::new('--allow-orphan', '--allow-orphan', [CompletionResultType]::ParameterName, 'Revoke even if a group that holds values is left with no member who is a recipient')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;group' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('create', 'create', [CompletionResultType]::ParameterValue, 'Create a new recipient group (you become its first member)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List groups and their members')
            [CompletionResult]::new('add', 'add', [CompletionResultType]::ParameterValue, 'Add a member to a group')
            [CompletionResult]::new('rm', 'rm', [CompletionResultType]::ParameterValue, 'Remove a member from a group, or delete the group entirely')
            [CompletionResult]::new('confirm', 'confirm', [CompletionResultType]::ParameterValue, 'Post-quantum vaults: check each member''s pair out of band and publish the pairs you confirm')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;group;create' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;group;ls' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output as JSON')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;group;add' {
            [CompletionResult]::new('--member', '--member', [CompletionResultType]::ParameterName, 'Recipient pubkey or display name to add. In a 3.x vault, GitHub display names ignore case and must match one key')
            [CompletionResult]::new('--pair', '--pair', [CompletionResultType]::ParameterName, 'Post-quantum vaults: the member''s pair you checked out of band')
            [CompletionResult]::new('--bundle', '--bundle', [CompletionResultType]::ParameterName, 'Post-quantum vaults: the member''s key bundle from a file (`-` for stdin), the source of their signing key')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--yes', '--yes', [CompletionResultType]::ParameterName, 'Post-quantum vaults: do not ask to compare the member''s pair; a pair held on another member''s word stays as it was')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;group;rm' {
            [CompletionResult]::new('--member', '--member', [CompletionResultType]::ParameterName, 'Recipient pubkey or display name to remove (omit to delete the group). In a 3.x vault, GitHub display names ignore case and must match one key')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;group;confirm' {
            [CompletionResult]::new('--pair', '--pair', [CompletionResultType]::ParameterName, 'The pair of one member, checked out of band')
            [CompletionResult]::new('--bundle', '--bundle', [CompletionResultType]::ParameterName, 'One member''s key bundle from a file (`-` for stdin)')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--yes', '--yes', [CompletionResultType]::ParameterName, 'Do not ask: confirms nothing a terminal comparison or --pair does not')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;group;help' {
            [CompletionResult]::new('create', 'create', [CompletionResultType]::ParameterValue, 'Create a new recipient group (you become its first member)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List groups and their members')
            [CompletionResult]::new('add', 'add', [CompletionResultType]::ParameterValue, 'Add a member to a group')
            [CompletionResult]::new('rm', 'rm', [CompletionResultType]::ParameterValue, 'Remove a member from a group, or delete the group entirely')
            [CompletionResult]::new('confirm', 'confirm', [CompletionResultType]::ParameterValue, 'Post-quantum vaults: check each member''s pair out of band and publish the pairs you confirm')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;group;help;create' {
            break
        }
        'murk;group;help;ls' {
            break
        }
        'murk;group;help;add' {
            break
        }
        'murk;group;help;rm' {
            break
        }
        'murk;group;help;confirm' {
            break
        }
        'murk;group;help;help' {
            break
        }
        'murk;salvage' {
            [CompletionResult]::new('--pair', '--pair', [CompletionResultType]::ParameterName, 'The signer''s pair you checked out of band')
            [CompletionResult]::new('--bundle', '--bundle', [CompletionResultType]::ParameterName, 'The signer''s key bundle from a file (`-` for stdin), compared at the terminal')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output JSON on stdout; the review stays on the terminal')
            [CompletionResult]::new('--unattributed', '--unattributed', [CompletionResultType]::ParameterName, 'Check only the revision''s integrity, not who signed it: every value is marked owed rotation')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;verify' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--signature-only', '--signature-only', [CompletionResultType]::ParameterName, 'Check only the vault signature, with no key')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;trust' {
            [CompletionResult]::new('--re-add', '--re-add', [CompletionResultType]::ParameterName, 'Trust a key this machine recorded as removed from the vault, or holds as a revoked agent grant, again. In 4.0, give the full recipient fingerprint (SHA256:…) or public key. In recovery, give the full fingerprint, or the legacy key this machine''s move record maps. A 3.x vault also accepts a name: GitHub display names ignore case, and if the name matches more than one recorded removal or revoked grant key, use a public key. Repeat for each key. A vault signed by or listing a removed key, or holding a revoked grant, is never trusted without it')
            [CompletionResult]::new('--shares-identity-with', '--shares-identity-with', [CompletionResultType]::ParameterName, 'Another vault file in this checkout with the same vault id. murk cannot tell two files with one vault id apart, and refuses such a vault. Review both files, then name the other file here: this machine trusts the vault at --vault and refuses the other path from then on')
            [CompletionResult]::new('--unverify', '--unverify', [CompletionResultType]::ParameterName, 'Post-quantum vaults: clear the verified flag of the pair this machine records for this recipient fingerprint, after a comparison at a terminal. Takes no other flag')
            [CompletionResult]::new('--forget-branch', '--forget-branch', [CompletionResultType]::ParameterName, 'Post-quantum vaults: forget what this machine recorded for this branch (its mark, and the groups, epochs, members and value record kept at the mark), to make room in a trust file that grew too large. Asks at a terminal first; never under --yes, in agent context or under MURK_STRICT. The checked-out branch is refused. Takes no other flag but --vault')
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--yes', '--yes', [CompletionResultType]::ParameterName, 'Accept without asking, for scripts. Review the vault first')
            [CompletionResult]::new('--print-key', '--print-key', [CompletionResultType]::ParameterName, 'Print your own trusted-signer entry (for MURK_TRUSTED_SIGNERS), in the form of the vault: in a 3.x vault also the signing-key fingerprint (for teammates to confirm). Then exit')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;doctor' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;scan' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;diff' {
            [CompletionResult]::new('--vault', '--vault', [CompletionResultType]::ParameterName, 'Vault filename')
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('--show-values', '--show-values', [CompletionResultType]::ParameterName, 'Show actual values (not just secret names)')
            [CompletionResult]::new('--json', '--json', [CompletionResultType]::ParameterName, 'Output JSON: {"secrets": [...], "changes": [...]} (values only with --show-values)')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;setup-merge-driver' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;merge-driver' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;completion' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('generate', 'generate', [CompletionResultType]::ParameterValue, 'Print completions to stdout')
            [CompletionResult]::new('install', 'install', [CompletionResultType]::ParameterValue, 'Install completions under your home directory')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;completion;generate' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help')
            break
        }
        'murk;completion;install' {
            [CompletionResult]::new('--retiring-key', '--retiring-key', [CompletionResultType]::ParameterName, 'The legacy key of a vault that moved to post-quantum keys: opens its 3.x revision, which the first load of the move on a machine compares with the 4.0 vault')
            [CompletionResult]::new('-h', '-h', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            [CompletionResult]::new('--help', '--help', [CompletionResultType]::ParameterName, 'Print help (see more with ''--help'')')
            break
        }
        'murk;completion;help' {
            [CompletionResult]::new('generate', 'generate', [CompletionResultType]::ParameterValue, 'Print completions to stdout')
            [CompletionResult]::new('install', 'install', [CompletionResultType]::ParameterValue, 'Install completions under your home directory')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;completion;help;generate' {
            break
        }
        'murk;completion;help;install' {
            break
        }
        'murk;completion;help;help' {
            break
        }
        'murk;help' {
            [CompletionResult]::new('init', 'init', [CompletionResultType]::ParameterValue, 'Initialize a vault or reuse its existing key')
            [CompletionResult]::new('env', 'env', [CompletionResultType]::ParameterValue, 'Write a .envrc for direnv integration')
            [CompletionResult]::new('restore', 'restore', [CompletionResultType]::ParameterValue, 'Print the key encoded by a BIP39 recovery phrase (saves nothing)')
            [CompletionResult]::new('recover', 'recover', [CompletionResultType]::ParameterValue, 'Print the BIP39 recovery phrase for your age key')
            [CompletionResult]::new('add', 'add', [CompletionResultType]::ParameterValue, 'Add or update a secret')
            [CompletionResult]::new('generate', 'generate', [CompletionResultType]::ParameterValue, 'Generate a random secret and store it')
            [CompletionResult]::new('rotate', 'rotate', [CompletionResultType]::ParameterValue, 'Rotate secrets with new values')
            [CompletionResult]::new('rm', 'rm', [CompletionResultType]::ParameterValue, 'Remove a secret')
            [CompletionResult]::new('get', 'get', [CompletionResultType]::ParameterValue, 'Get a single decrypted value')
            [CompletionResult]::new('edit', 'edit', [CompletionResultType]::ParameterValue, 'Edit secrets in $EDITOR (experimental)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List all secret names')
            [CompletionResult]::new('export', 'export', [CompletionResultType]::ParameterValue, 'Export all secrets as shell export statements')
            [CompletionResult]::new('import', 'import', [CompletionResultType]::ParameterValue, 'Import secrets from a .env file')
            [CompletionResult]::new('describe', 'describe', [CompletionResultType]::ParameterValue, 'Set a secret''s description, example, tags and rotation or expiry policy')
            [CompletionResult]::new('info', 'info', [CompletionResultType]::ParameterValue, 'Show public schema and key info')
            [CompletionResult]::new('skeleton', 'skeleton', [CompletionResultType]::ParameterValue, 'Export schema-only vault with no secrets or recipients')
            [CompletionResult]::new('exec', 'exec', [CompletionResultType]::ParameterValue, 'Run a command with secrets injected as environment variables')
            [CompletionResult]::new('agent', 'agent', [CompletionResultType]::ParameterValue, 'Give AI agents scoped, time-limited access to secrets (experimental)')
            [CompletionResult]::new('mcp', 'mcp', [CompletionResultType]::ParameterValue, 'Run an MCP (Model Context Protocol) stdio server for AI agents (experimental)')
            [CompletionResult]::new('policy', 'policy', [CompletionResultType]::ParameterValue, 'Manage the agent access policy (experimental)')
            [CompletionResult]::new('circle', 'circle', [CompletionResultType]::ParameterValue, 'Manage recipients')
            [CompletionResult]::new('authorize', 'authorize', [CompletionResultType]::ParameterValue, 'Add a recipient to the vault')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Remove a recipient from the vault')
            [CompletionResult]::new('group', 'group', [CompletionResultType]::ParameterValue, 'Manage recipient groups (experimental)')
            [CompletionResult]::new('salvage', 'salvage', [CompletionResultType]::ParameterValue, 'Post-quantum vaults: show the values of a revision from before a revoke, which this machine refuses to load')
            [CompletionResult]::new('verify', 'verify', [CompletionResultType]::ParameterValue, 'Verify vault integrity without exporting secrets')
            [CompletionResult]::new('trust', 'trust', [CompletionResultType]::ParameterValue, 'Review who signed the vault and what changed, then trust it on this machine')
            [CompletionResult]::new('doctor', 'doctor', [CompletionResultType]::ParameterValue, 'Check the surrounding repo for hygiene issues')
            [CompletionResult]::new('scan', 'scan', [CompletionResultType]::ParameterValue, 'Scan files for leaked secret values')
            [CompletionResult]::new('diff', 'diff', [CompletionResultType]::ParameterValue, 'Show secret and access changes vs a git ref (experimental)')
            [CompletionResult]::new('setup-merge-driver', 'setup-merge-driver', [CompletionResultType]::ParameterValue, 'Configure git to use murk''s merge driver for vault files named `*.murk` or `.murk.*` (experimental)')
            [CompletionResult]::new('merge-driver', 'merge-driver', [CompletionResultType]::ParameterValue, 'Git merge driver for .murk vault files (called by git, experimental)')
            [CompletionResult]::new('completion', 'completion', [CompletionResultType]::ParameterValue, 'Generate or install shell completions')
            [CompletionResult]::new('help', 'help', [CompletionResultType]::ParameterValue, 'Print this message or the help of the given subcommand(s)')
            break
        }
        'murk;help;init' {
            break
        }
        'murk;help;env' {
            break
        }
        'murk;help;restore' {
            break
        }
        'murk;help;recover' {
            break
        }
        'murk;help;add' {
            break
        }
        'murk;help;generate' {
            break
        }
        'murk;help;rotate' {
            break
        }
        'murk;help;rm' {
            break
        }
        'murk;help;get' {
            break
        }
        'murk;help;edit' {
            break
        }
        'murk;help;ls' {
            break
        }
        'murk;help;export' {
            break
        }
        'murk;help;import' {
            break
        }
        'murk;help;describe' {
            break
        }
        'murk;help;info' {
            break
        }
        'murk;help;skeleton' {
            break
        }
        'murk;help;exec' {
            break
        }
        'murk;help;agent' {
            [CompletionResult]::new('plan', 'plan', [CompletionResultType]::ParameterValue, 'Emit schema-only context safe to paste into an AI agent prompt (experimental)')
            [CompletionResult]::new('exec', 'exec', [CompletionResultType]::ParameterValue, 'Run a command with strict agent-safe defaults (experimental)')
            [CompletionResult]::new('grant', 'grant', [CompletionResultType]::ParameterValue, 'Mint a scoped ephemeral key that can read only the named secrets (experimental)')
            [CompletionResult]::new('init', 'init', [CompletionResultType]::ParameterValue, 'Mint a scoped grant and print how to run the agent safely (experimental)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List active agent grants and their TTLs (experimental)')
            [CompletionResult]::new('check', 'check', [CompletionResultType]::ParameterValue, 'Report which credentials this process can reach, without printing key material (experimental)')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Revoke an agent grant (experimental)')
            [CompletionResult]::new('connect', 'connect', [CompletionResultType]::ParameterValue, 'Add `murk mcp` to an AI client''s MCP config and mint a scoped grant for it (experimental)')
            [CompletionResult]::new('disconnect', 'disconnect', [CompletionResultType]::ParameterValue, 'Remove murk''s entry from an AI editor''s MCP config (experimental)')
            break
        }
        'murk;help;agent;plan' {
            break
        }
        'murk;help;agent;exec' {
            break
        }
        'murk;help;agent;grant' {
            break
        }
        'murk;help;agent;init' {
            break
        }
        'murk;help;agent;ls' {
            break
        }
        'murk;help;agent;check' {
            break
        }
        'murk;help;agent;revoke' {
            break
        }
        'murk;help;agent;connect' {
            break
        }
        'murk;help;agent;disconnect' {
            break
        }
        'murk;help;mcp' {
            break
        }
        'murk;help;policy' {
            [CompletionResult]::new('show', 'show', [CompletionResultType]::ParameterValue, 'Show the agent access policy (works without a key)')
            [CompletionResult]::new('set', 'set', [CompletionResultType]::ParameterValue, 'Set the agent allow-list: agents may only receive secrets carrying one of these tags')
            [CompletionResult]::new('clear', 'clear', [CompletionResultType]::ParameterValue, 'Remove the policy. Agent mode becomes unrestricted again')
            break
        }
        'murk;help;policy;show' {
            break
        }
        'murk;help;policy;set' {
            break
        }
        'murk;help;policy;clear' {
            break
        }
        'murk;help;circle' {
            [CompletionResult]::new('authorize', 'authorize', [CompletionResultType]::ParameterValue, 'Add a recipient to the vault')
            [CompletionResult]::new('revoke', 'revoke', [CompletionResultType]::ParameterValue, 'Remove a recipient from the vault')
            [CompletionResult]::new('migrate', 'migrate', [CompletionResultType]::ParameterValue, 'Move this 3.x vault to post-quantum keys: hand over your key, then switch (experimental)')
            break
        }
        'murk;help;circle;authorize' {
            break
        }
        'murk;help;circle;revoke' {
            break
        }
        'murk;help;circle;migrate' {
            break
        }
        'murk;help;authorize' {
            break
        }
        'murk;help;revoke' {
            break
        }
        'murk;help;group' {
            [CompletionResult]::new('create', 'create', [CompletionResultType]::ParameterValue, 'Create a new recipient group (you become its first member)')
            [CompletionResult]::new('ls', 'ls', [CompletionResultType]::ParameterValue, 'List groups and their members')
            [CompletionResult]::new('add', 'add', [CompletionResultType]::ParameterValue, 'Add a member to a group')
            [CompletionResult]::new('rm', 'rm', [CompletionResultType]::ParameterValue, 'Remove a member from a group, or delete the group entirely')
            [CompletionResult]::new('confirm', 'confirm', [CompletionResultType]::ParameterValue, 'Post-quantum vaults: check each member''s pair out of band and publish the pairs you confirm')
            break
        }
        'murk;help;group;create' {
            break
        }
        'murk;help;group;ls' {
            break
        }
        'murk;help;group;add' {
            break
        }
        'murk;help;group;rm' {
            break
        }
        'murk;help;group;confirm' {
            break
        }
        'murk;help;salvage' {
            break
        }
        'murk;help;verify' {
            break
        }
        'murk;help;trust' {
            break
        }
        'murk;help;doctor' {
            break
        }
        'murk;help;scan' {
            break
        }
        'murk;help;diff' {
            break
        }
        'murk;help;setup-merge-driver' {
            break
        }
        'murk;help;merge-driver' {
            break
        }
        'murk;help;completion' {
            [CompletionResult]::new('generate', 'generate', [CompletionResultType]::ParameterValue, 'Print completions to stdout')
            [CompletionResult]::new('install', 'install', [CompletionResultType]::ParameterValue, 'Install completions under your home directory')
            break
        }
        'murk;help;completion;generate' {
            break
        }
        'murk;help;completion;install' {
            break
        }
        'murk;help;help' {
            break
        }
    })

    $completions.Where{ $_.CompletionText -like "$wordToComplete*" } |
        Sort-Object -Property ListItemText
}
