// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// bb plugin: grant-scoped murk secrets for agent threads.
//
// Agents get two native tools — murk_plan (value-free schema) and murk_get
// (grant-gated reads). Grants are minted by the operator with `bb murk grant
// mint`, which uses murk's own grant machinery: an ephemeral age identity that
// can decrypt exactly the named keys. By default murk_get delivers values as a
// 0600 dotenv file in the thread's worktree and returns only key names + the
// file path; a grant minted with --reveal (and allowed by settings) may return
// its keys' values inline. Everything fails closed: unknown keys, expired
// TTLs, revoked grants, non-local hosts.
import { existsSync, mkdirSync, realpathSync, rmSync } from "node:fs";
import { homedir } from "node:os";
import * as path from "node:path";
import type { BbPluginApi } from "@get-bb/plugin-sdk";
import { z } from "zod";
import { withGrantIdentity } from "./lib/binding";
import { KEY_NAME_PATTERN, renderDotenv } from "./lib/dotenv";
import { GRANT_MIGRATIONS, GrantStore, isExpired, type GrantRecord } from "./lib/grants";
import { agentPlan, mintGrant, redactKeyPaths, resolveOperatorKey, revokeGrant, runMurk, shellQuote } from "./lib/murk-cli";
import { legacyUpgradeRefusal, readVaultFormat, vaultCheckout } from "./lib/vault-format";

/**
 * Per-thread delivery filename. Namespacing by thread id means the plugin
 * never guesses at a user's filename and never collides across threads
 * sharing one worktree/environment.
 */
function deliveryFilename(threadId: string): string {
  return `.murk-${threadId}.env`;
}

const PRIMARY_HOST_TTL_MS = 60_000;
/** Backoff for a failed provider-coverage call: first retry, then doubling to the cap. */
const COVER_RETRY_FIRST_MS = 1_000;
const COVER_RETRY_MAX_MS = 30_000;

const TOOL_IDS = ["murk_plan", "murk_get"];
const SKILL_IDS = ["murk"];
const REVOKE_USAGE = "usage: bb murk grant revoke [--forget] <grantId>";

interface ThreadTarget {
  worktree: string;
  hostId: string;
}

/**
 * Resolve symlinks in a vault path, so /var/folders and /private/var (macOS)
 * name one vault: git reports resolved paths, and vaultCheckout compares
 * against them.
 */
function canonicalVault(vaultPath: string): string {
  try {
    return realpathSync(vaultPath);
  } catch {
    return vaultPath;
  }
}

/**
 * Grant scope: `thread "Title" (id)`, `thread id` when the title is unknown, or
 * `every thread in project id`. A title is user text: one quoted line, with
 * every control, line-break and bidi character escaped, so it cannot forge or
 * reorder lines on screen.
 */
function scopeText(grant: GrantRecord, title: string | null): string {
  if (!grant.threadId) return `every thread in project ${grant.projectId}`;
  if (!title) return `thread ${grant.threadId}`;
  const quoted = JSON.stringify(title).replace(
    UNSAFE_ON_SCREEN,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
  return `thread ${quoted} (${grant.threadId})`;
}

/**
 * Characters that can forge or reorder lines on screen: controls (C0, DEL,
 * C1), line and paragraph separators, and bidi marks, embeddings, overrides
 * and isolates.
 */
const UNSAFE_ON_SCREEN = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;

/** A path under the home directory as `~/…`. */
function tildePath(p: string): string {
  const home = homedir();
  return p.startsWith(home + path.sep) ? "~" + p.slice(home.length) : p;
}

/** One aligned label row of command output: `  Label     text`. */
function row(label: string, text: string): string {
  return `  ${label.padEnd(10)}${text}`;
}

/** `items` joined with commas, wrapped into label rows no wider than 80 columns. */
function wrappedRows(label: string, items: readonly string[]): string[] {
  const lines: string[] = [];
  let line = "";
  for (const item of items) {
    const next = line ? `${line}, ${item}` : item;
    if (line && 12 + next.length > 80) {
      lines.push(`${line},`);
      line = item;
    } else {
      line = next;
    }
  }
  lines.push(line);
  return lines.map((text, i) => row(i === 0 ? label : "", text));
}

/** A span to the nearest minute: "1 hour", "1 day 2 hours 5 minutes". */
function formatSpan(ms: number): string {
  const totalMinutes = Math.round(ms / 60_000);
  if (totalMinutes < 1) return "less than a minute";
  const units: Array<[number, string]> = [
    [Math.floor(totalMinutes / 1440), "day"],
    [Math.floor((totalMinutes % 1440) / 60), "hour"],
    [totalMinutes % 60, "minute"],
  ];
  return units
    .filter(([count]) => count > 0)
    .map(([count, unit]) => `${count} ${unit}${count === 1 ? "" : "s"}`)
    .join(" ");
}

/**
 * `text` with every character in `UNSAFE_ON_SCREEN` written out ("\n",
 * "\x1b", "\u202e"), so text the plugin does not control (murk's report, a
 * path) prints on one line and cannot move the cursor, reorder the line, or
 * forge a line of the advice around it.
 */
function oneLine(text: string): string {
  return text.replace(UNSAFE_ON_SCREEN, (c) => {
    if (c === "\n") return "\\n";
    if (c === "\r") return "\\r";
    if (c === "\t") return "\\t";
    const code = c.charCodeAt(0);
    return code < 0x100 ? `\\x${code.toString(16).padStart(2, "0")}` : `\\u${code.toString(16).padStart(4, "0")}`;
  });
}

/** "in 2 hours, at 17:01 (22:01 UTC)" for a future time, "3 hours ago, at …" for a past one. */
function formatWhen(iso: string, now: Date): string {
  const ms = Date.parse(iso) - now.getTime();
  const span = ms > 0 ? `in ${formatSpan(ms)}` : `${formatSpan(-ms)} ago`;
  return `${span}, at ${formatTime(iso, now)}`;
}

/**
 * Local clock time with UTC in brackets: "21:40 (20:40 UTC)". Adds the date
 * when the time is not today. On a UTC host, shows UTC alone.
 */
function formatTime(iso: string, now: Date): string {
  const at = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, "0");
  const local = (d: Date) => ({
    day: `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`,
    time: `${pad(d.getHours())}:${pad(d.getMinutes())}`,
  });
  const utc = (d: Date) => ({ day: d.toISOString().slice(0, 10), time: d.toISOString().slice(11, 16) });
  const show = (part: (d: Date) => { day: string; time: string }) => {
    const { day, time } = part(at);
    return day === part(now).day ? time : `${day} ${time}`;
  };
  return at.getTimezoneOffset() === 0 ? `${show(utc)} UTC` : `${show(local)} (${show(utc)} UTC)`;
}

export default async function plugin(bb: BbPluginApi) {
  const settings = bb.settings.define({
    keyFile: {
      type: "string",
      label: "Operator key file",
      description:
        "Optional. Absolute path to your murk key file: the MURK_KEY_FILE path that murk init wrote to the vault's .env. " +
        "bb murk grant mint and grant revoke sign the vault with it. The plugin passes it only to the murk commands " +
        "it runs on the bb server, never to agent threads. Leave blank to use MURK_KEY_FILE or MURK_KEY from the " +
        "bb server's environment, or, if neither is set, the key murk stored for the vault in ~/.config/murk/keys.",
      default: "",
    },
    vaultPath: {
      type: "string",
      label: "Vault path",
      description:
        "Absolute path to the murk vault. Leave blank to use the .murk file in each thread's worktree.",
      default: "",
    },
    allowRevealGrants: {
      type: "boolean",
      label: "Allow reveal grants",
      description:
        "When on, a grant minted with --reveal lets murk_get return its values in the tool result, " +
        "where the agent and the saved transcript can see them. " +
        "When off, minting with --reveal fails and every grant delivers values to a file only.",
      default: true,
    },
  });

  const db = bb.storage.database();
  bb.storage.migrate(db, GRANT_MIGRATIONS);
  const store = new GrantStore(db);

  // Identity key material lives ONLY here, as 0600 files in the plugin's own
  // data directory — never in SQLite, kv, or anything frontend-readable.
  function agentKeysDir(): string {
    const dir = path.join(bb.server.experimental_dataDir, "plugins", bb.pluginId, "agent-keys");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    return dir;
  }

  async function vaultOverride(): Promise<string | null> {
    const { vaultPath } = await settings.get();
    const trimmed = vaultPath.trim();
    if (!trimmed) return null;
    if (!path.isAbsolute(trimmed)) throw new Error(`the vaultPath setting must be an absolute path, got ${trimmed}`);
    return trimmed;
  }

  // ---- local-host gate -----------------------------------------------------
  // v1 is local-host-only. The documented contract for "the server's own
  // machine" is SystemConfigResponse.primaryHostId (bb.sdk.system.config);
  // bb.sdk.files documents that an omitted hostId targets that same
  // "primary/local host". The gate fails closed: unknown or null primary host
  // withholds the tools, and execute() re-checks asynchronously.
  const gate: { primaryHostId: string | null | undefined; fetchedAt: number } = {
    primaryHostId: undefined,
    fetchedAt: 0,
  };

  async function primaryHostId(): Promise<string | null> {
    const now = Date.now();
    if (gate.primaryHostId !== undefined && now - gate.fetchedAt < PRIMARY_HOST_TTL_MS) {
      return gate.primaryHostId;
    }
    try {
      const config = await bb.sdk.system.config();
      gate.primaryHostId = config.primaryHostId ?? null;
      gate.fetchedAt = now;
    } catch (error) {
      bb.log.warn(`could not resolve the primary host id: ${error instanceof Error ? error.message : String(error)}`);
      return gate.primaryHostId ?? null;
    }
    return gate.primaryHostId;
  }

  bb.agents.configure((context) => {
    const known = gate.primaryHostId !== undefined && gate.primaryHostId !== null;
    if (!known) void primaryHostId(); // warm the cache for the next resolution; withhold now
    const local = known && context.host?.id === gate.primaryHostId;
    return local ? { tools: TOOL_IDS, skills: SKILL_IDS } : { tools: [], skills: [] };
  });

  async function requireLocal(hostId: string): Promise<void> {
    const primary = await primaryHostId();
    if (primary === null || hostId !== primary) {
      throw new Error(
        "murk tools are local-host-only in v1: this thread's environment does not run on the bb server's own host",
      );
    }
  }

  // ---- thread → worktree resolution ---------------------------------------
  async function resolveThreadTarget(threadId: string): Promise<ThreadTarget> {
    const thread = await bb.sdk.threads.get({ threadId });
    if (!thread.environmentId) throw new Error("this thread has no environment to deliver secrets into");
    const environment = await bb.sdk.environments.get({ environmentId: thread.environmentId });
    if (!environment.path) throw new Error("this thread's environment has no workspace path");
    await requireLocal(environment.hostId);
    return { worktree: environment.path, hostId: environment.hostId };
  }

  /**
   * A tool error result. Tool results reach the agent, so key file paths are
   * redacted (murk and the binding name the key file in some errors). The
   * operator's own `bb murk grant` output keeps full paths.
   */
  async function toolError(message: string): Promise<{ content: Array<{ type: "text"; text: string }>; isError: true }> {
    const text = redactKeyPaths(`murk: ${message}`, {
      files: [
        (await settings.get()).keyFile.trim(),
        process.env.MURK_KEY_FILE,
        ...store.list({ includeRevoked: true }).map((grant) => grant.keyPath),
      ],
      dirs: [path.join(homedir(), ".config", "murk", "keys"), agentKeysDir()],
    });
    return { content: [{ type: "text", text }], isError: true };
  }

  // ---- key → grant resolution ----------------------------------------------
  /**
   * Map requested keys to covering grants. Every explicitly requested key must
   * be covered by an active grant or the whole call fails closed. When reveal
   * grants are allowed, a covering reveal grant wins for its keys.
   */
  function assignGrants(
    requested: string[],
    grants: GrantRecord[],
    allowReveal: boolean,
    threadId: string,
  ): Map<string, GrantRecord> {
    const assignment = new Map<string, GrantRecord>();
    for (const key of requested) {
      const covering = grants.filter((grant) => grant.keys.includes(key));
      if (covering.length === 0) {
        throw new Error(
          `${key} is not covered by any active grant for this thread — ` +
            `ask the user to mint one with: bb murk grant mint --keys ${key} --thread ${threadId}`,
        );
      }
      const revealGrant = allowReveal ? covering.find((grant) => grant.reveal) : undefined;
      assignment.set(key, revealGrant ?? covering[0]);
    }
    return assignment;
  }

  /** Decrypt each key with its assigned grant identity. Fails closed per key. */
  function decryptAssigned(assignment: Map<string, GrantRecord>): Map<string, string> {
    const byGrant = new Map<GrantRecord, string[]>();
    for (const [key, grant] of assignment) {
      byGrant.set(grant, [...(byGrant.get(grant) ?? []), key]);
    }
    const values = new Map<string, string>();
    for (const [grant, keys] of byGrant) {
      withGrantIdentity(grant.keyPath, grant.vaultPath, (vault) => {
        for (const key of keys) {
          const value = vault.get(key);
          if (value === null) {
            throw new Error(`${key}: not found or outside grant ${grant.id}'s scope`);
          }
          values.set(key, value);
        }
      });
    }
    return values;
  }

  // ---- murk_plan -----------------------------------------------------------
  bb.agents.registerTool({
    name: "murk_plan",
    description:
      "List the murk vault's secret schema — key names and tags only, as JSON. " +
      "Never returns secret values. Use murk_get to read keys covered by a grant.",
    presentation: {
      label: { pending: "Reading murk schema", completed: "Read murk schema" },
    },
    parameters: z.object({
      tags: z.array(z.string()).optional().describe("Only include keys carrying one of these tags"),
    }),
    async execute({ tags }, { threadId }) {
      try {
        const target = await resolveThreadTarget(threadId);
        const vaultPath = canonicalVault((await vaultOverride()) ?? path.join(target.worktree, ".murk"));
        const entries = await agentPlan(vaultPath, tags);
        // Key names and tags only — no descriptions, examples, paths, or
        // grant annotations. Values never existed on this path at all.
        const schema = entries.map((entry) => ({ key: entry.key, tags: entry.tags ?? [] }));
        return JSON.stringify({ entries: schema }, null, 2);
      } catch (error) {
        return await toolError(error instanceof Error ? error.message : String(error));
      }
    },
  });

  // ---- murk_get ------------------------------------------------------------
  bb.agents.registerTool({
    name: "murk_get",
    description:
      "Fetch granted murk secrets. By default the values are written to a 0600 dotenv file " +
      "(.murk-<threadId>.env) in this thread's worktree and only key names + the file path are returned; " +
      "values appear inline only for keys covered by a reveal grant. Keys outside the thread's grants fail closed.",
    instructions:
      "murk_get delivers secrets as a dotenv file by default — source it or pass it to tools; " +
      "never print its contents. The file is deleted when the thread goes idle, so re-fetch in a later " +
      "turn instead of caching values. Treat any inline revealed value as sensitive: never echo, log, or commit it.",
    presentation: {
      label: { pending: "Fetching murk secrets", completed: "Fetched murk secrets" },
    },
    parameters: z.object({
      keys: z
        .array(z.string().regex(KEY_NAME_PATTERN))
        .min(1)
        .optional()
        .describe("Key names to fetch; omit to fetch every key granted to this thread"),
    }),
    async execute({ keys }, { threadId, projectId }) {
      try {
        const target = await resolveThreadTarget(threadId);
        const { allowRevealGrants } = await settings.get();
        const grants = store.activeFor(projectId, threadId);
        if (grants.length === 0) {
          return await toolError(
            "no active grant covers this thread — ask the user to mint one with: " +
              `bb murk grant mint --keys KEY[,KEY…] --thread ${threadId}`,
          );
        }
        const requested = keys ?? [...new Set(grants.flatMap((grant) => grant.keys))];
        const assignment = assignGrants(requested, grants, allowRevealGrants, threadId);
        const values = decryptAssigned(assignment);

        const revealKeys = requested.filter((key) => allowRevealGrants && assignment.get(key)?.reveal);
        const fileKeys = requested.filter((key) => !revealKeys.includes(key));

        const filePath = path.join(target.worktree, deliveryFilename(threadId));
        let deliveredToFile: string[] = [];
        if (fileKeys.length > 0) {
          // Merge with keys already delivered to this thread's file so a second
          // murk_get does not clobber the first. Values are always re-read from
          // the vault; stale (expired/revoked) merge keys are dropped silently.
          const previous = store
            .deliveriesFor(threadId)
            .filter((delivery) => delivery.filePath === filePath)
            .flatMap((delivery) => delivery.keys)
            .filter((key) => !requested.includes(key));
          const mergeValues = new Map<string, string>();
          for (const key of previous) {
            try {
              const merged = decryptAssigned(assignGrants([key], grants, false, threadId));
              const value = merged.get(key);
              if (value !== undefined) mergeValues.set(key, value);
            } catch {
              // dropped from the merged file: no longer covered
            }
          }
          deliveredToFile = [...new Set([...fileKeys, ...mergeValues.keys()])].sort();
          const entries = deliveredToFile.map((key): readonly [string, string] => {
            const value = values.get(key) ?? mergeValues.get(key);
            if (value === undefined) throw new Error(`${key}: lost during delivery merge`);
            return [key, value] as const;
          });
          // Invariant: never write over or delete bytes the plugin did not
          // write, across the file's whole life. No delivery record → the
          // first write is create-only (an existing file belongs to the
          // user). Owned path → CAS against the sha256 of the plugin's own
          // last write, so a file the user replaced after delivery is left
          // alone and ownership is relinquished.
          const owning = store.deliveriesFor(threadId).find((delivery) => delivery.filePath === filePath);
          const saved = await bb.sdk.files.write({
            hostId: target.hostId,
            path: filePath,
            rootPath: target.worktree,
            content: renderDotenv(entries),
            mode: 0o600,
            expectedSha256: owning ? owning.sha256 : null,
          });
          if (saved.outcome === "conflict") {
            if (owning) {
              store.forgetDelivery(threadId, filePath);
              return await toolError(
                `the file at ${filePath} was modified externally since the plugin wrote it — ` +
                  "it will not be touched again; move it aside and call murk_get again",
              );
            }
            return await toolError(
              `a file already exists at ${filePath} that this plugin did not create — ` +
                "move it aside (or delete it) and call murk_get again",
            );
          }
          store.recordDelivery({
            threadId,
            hostId: target.hostId,
            rootPath: target.worktree,
            filePath,
            keys: deliveredToFile,
            sha256: saved.sha256,
          });
        }

        const result: Record<string, unknown> = {};
        if (fileKeys.length > 0) {
          result.file = filePath;
          result.delivered = deliveredToFile;
          result.note = "values are in the file only (mode 0600); it is deleted when this thread goes idle — do not commit it";
        }
        if (revealKeys.length > 0) {
          result.revealed = Object.fromEntries(revealKeys.map((key) => [key, values.get(key)]));
        }
        return JSON.stringify(result, null, 2);
      } catch (error) {
        return await toolError(error instanceof Error ? error.message : String(error));
      }
    },
  });

  // ---- agent context for every provider ------------------------------------
  // murk_get is the sanctioned path to secrets, but an agent's shell can still
  // run `murk` itself. Outside an agent context, murk falls back to
  // the operator's stored key (~/.config/murk/keys, sibling git worktrees
  // included), and an inherited MURK_KEY / MURK_KEY_FILE is the operator's
  // identity outright. Every provider process therefore starts as an agent
  // context with no usable key, so a direct `murk` call fails closed.
  //
  // MURK_KEY_FILE gets a path that can never exist rather than "": some
  // providers (omp) refill an empty variable from dotenv files in the launch
  // dir and the home dir, where `murk init` leaves a MURK_KEY_FILE pointer at
  // the operator key. MURK_KEY is blanked, which masks an inherited one; if a
  // dotenv file refills it with a legacy inline key, murk refuses MURK_KEY and
  // MURK_KEY_FILE set together, so that fails closed too. A child handed a
  // grant through MURK_KEY_FILE alone (a `murk agent connect` MCP entry) still
  // works. A guardrail, not a sandbox: the agent runs as the operator's user.
  const agentContextEnv = [
    { name: "MURK_AGENT", value: "1", reason: "Run murk as an agent context: no fallback to the operator's stored key" },
    { name: "MURK_KEY", value: "", reason: "Blank any operator key inherited from the host environment" },
    {
      name: "MURK_KEY_FILE",
      value: "/dev/null/none",
      reason: "Shadow any operator key file from the host environment or a dotenv file; this path can never exist",
    },
  ];
  const coveredProviders = new Set<string>();
  const coverRetry: { timer: NodeJS.Timeout | null; delayMs: number; failing: boolean; disposed: boolean } = {
    timer: null,
    delayMs: COVER_RETRY_FIRST_MS,
    failing: false,
    disposed: false,
  };

  // Env contributions are keyed by exact provider id, so cover every provider
  // in the catalog: at load, and again whenever a thread is created, which
  // picks up providers registered after this plugin (boot order, a new custom
  // ACP agent). Never rejects. A failed call retries on its own with backoff,
  // because a thread resumed after a bb restart fires no thread.created.
  async function coverProviders(): Promise<void> {
    try {
      const ids = (await bb.sdk.providers.catalog()).map((provider) => provider.id);
      for (const id of ids) {
        if (coveredProviders.has(id)) continue;
        bb.providers.experimental_contributeEnv(id, () => agentContextEnv);
        coveredProviders.add(id);
      }
    } catch (error) {
      if (coverRetry.disposed) return;
      if (!coverRetry.failing) {
        coverRetry.failing = true;
        bb.log.warn(
          `could not cover providers for murk agent context, retrying: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      if (coverRetry.timer === null) {
        coverRetry.timer = setTimeout(() => {
          coverRetry.timer = null;
          void coverProviders();
        }, coverRetry.delayMs);
        coverRetry.delayMs = Math.min(coverRetry.delayMs * 2, COVER_RETRY_MAX_MS);
      }
      return;
    }
    clearTimeout(coverRetry.timer ?? undefined);
    coverRetry.timer = null;
    coverRetry.delayMs = COVER_RETRY_FIRST_MS;
    if (coverRetry.failing) bb.log.info("covered every provider for murk agent context");
    coverRetry.failing = false;
  }
  bb.events.on("thread.created", () => coverProviders());
  bb.onDispose(() => {
    coverRetry.disposed = true;
    clearTimeout(coverRetry.timer ?? undefined);
    coverRetry.timer = null;
  });

  // ---- delivered-file cleanup ----------------------------------------------
  bb.events.on("thread.idle", async ({ thread }) => {
    const deliveries = store.deliveriesFor(thread.id);
    if (deliveries.length === 0) return;
    let removed = 0;
    for (const delivery of deliveries) {
      // files.remove has no CAS guard, so read-compare-then-remove: delete
      // only when the file still hashes to the plugin's own last write.
      // Mismatch, missing file, or read error → leave the file alone.
      try {
        const current = await bb.sdk.files.read({
          hostId: delivery.hostId,
          path: delivery.filePath,
          rootPath: delivery.rootPath,
        });
        if (current.sha256 === delivery.sha256) {
          await bb.sdk.files.remove({
            hostId: delivery.hostId,
            path: delivery.filePath,
            rootPath: delivery.rootPath,
          });
          removed++;
        } else {
          bb.log.info(`leaving ${delivery.filePath} in place: modified externally since delivery`);
        }
      } catch (error) {
        // Already gone (or the worktree was destroyed) — nothing to clean.
        bb.log.debug(
          `delivery cleanup for ${delivery.filePath}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }
    store.clearDeliveries(thread.id);
    bb.log.info(`removed ${removed} delivered env file(s) for idle thread ${thread.id}`);
  });

  // ---- bb murk CLI ---------------------------------------------------------
  bb.cli.register({
    name: "murk",
    summary: "Scoped murk secret grants for agent threads",
    commands: [
      {
        name: "grant-mint",
        summary: "Mint a scoped grant (ephemeral murk identity for exactly the named keys)",
        usage:
          "bb murk grant mint --keys KEY[,KEY…] [--ttl 2h] [--thread <threadId>] [--project <projectId>] [--reveal] [--upgrade]",
      },
      {
        name: "grant-list",
        summary: "List grants with scope, keys, expiry, and reveal status",
        usage: "bb murk grant list [--all]",
      },
      {
        name: "grant-revoke",
        summary: "Revoke a grant: remove its vault identity and delete its key file",
        usage: "bb murk grant revoke [--forget] <grantId>",
      },
    ],
    async run(argv, ctx) {
      try {
        if (argv[0] !== "grant") {
          return { exitCode: 1, stderr: "usage: bb murk grant <mint|list|revoke> …" };
        }
        const sub = argv[1];
        const rest = argv.slice(2);
        if ((sub === "mint" || sub === "revoke") && ctx.threadId) return refuseFromThread(sub, ctx.threadId);
        if (sub === "mint") return await cliMint(rest, ctx.cwd, ctx.projectId);
        if (sub === "list") return await cliList(rest.includes("--all"), Boolean(ctx.threadId));
        if (sub === "revoke") {
          const forget = rest[0] === "--forget" || rest[1] === "--forget";
          const ids = rest.filter((arg) => arg !== "--forget");
          if (rest.length !== (forget ? 2 : 1) || ids.length !== 1 || ids[0].startsWith("-")) {
            return { exitCode: 1, stderr: REVOKE_USAGE };
          }
          return await serializedRevoke(ids[0], () => cliRevoke(ids[0], forget));
        }
        return { exitCode: 1, stderr: "usage: bb murk grant <mint|list|revoke> …" };
      } catch (error) {
        return { exitCode: 1, stderr: `murk: ${error instanceof Error ? error.message : String(error)}` };
      }
    },
  });

  /**
   * Granting and revoking secrets is the user's decision, never an agent's: a
   * thread that could mint would grant itself any key. The bb CLI forwards
   * the caller's thread id (BB_THREAD_ID, set in every thread's shell), so a
   * call that carries one is refused. A guardrail, not a sandbox: a process
   * that clears BB_THREAD_ID, or calls the server directly, looks like the
   * user's terminal.
   */
  function refuseFromThread(sub: "mint" | "revoke", threadId: string): { exitCode: number; stderr: string } {
    const command =
      sub === "mint" ? `bb murk grant mint --keys KEY[,KEY…] --thread ${threadId}` : "bb murk grant revoke <grantId>";
    return {
      exitCode: 1,
      stderr:
        `murk: bb murk grant ${sub} is refused from a bb thread. This call came from thread ${threadId}. ` +
        `Only the user grants or revokes secrets. Ask the user to run this in their own terminal: ${command}\n` +
        "That terminal must be outside bb threads, because the bb CLI reports the thread of the shell it runs in.",
    };
  }

  interface MintFlags {
    keys: string[];
    ttl: string;
    thread: string | null;
    project: string | null;
    reveal: boolean;
    /** Allow this mint to make a pre-0.14 vault's first 0.14 save. */
    upgrade: boolean;
  }

  function parseMintFlags(argv: string[]): MintFlags {
    const flags: MintFlags = { keys: [], ttl: "2h", thread: null, project: null, reveal: false, upgrade: false };
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i];
      const takeValue = (): string => {
        const value = argv[++i];
        if (value === undefined || value.startsWith("--")) throw new Error(`${arg} needs a value`);
        return value;
      };
      if (arg === "--keys") flags.keys.push(...takeValue().split(",").map((key) => key.trim()).filter(Boolean));
      else if (arg === "--ttl") flags.ttl = takeValue();
      else if (arg === "--thread") flags.thread = takeValue();
      else if (arg === "--project") flags.project = takeValue();
      else if (arg === "--reveal") flags.reveal = true;
      else if (arg === "--upgrade") flags.upgrade = true;
      else throw new Error(`unknown flag ${arg}`);
    }
    if (flags.keys.length === 0) throw new Error("--keys is required (fails closed): name every key this grant may read");
    for (const key of flags.keys) {
      if (!KEY_NAME_PATTERN.test(key)) throw new Error(`${key} is not a valid secret key name`);
    }
    return flags;
  }

  async function cliMint(
    argv: string[],
    cwd: string | undefined,
    ctxProjectId: string | undefined,
  ): Promise<{ exitCode: number; stdout?: string; stderr?: string }> {
    const flags = parseMintFlags(argv);
    const { allowRevealGrants, keyFile } = await settings.get();

    if (flags.reveal && !allowRevealGrants) {
      return {
        exitCode: 1,
        stderr: "murk: reveal grants are disabled (plugin setting allowRevealGrants=false)",
      };
    }

    // Resolve project + vault. Grants default to project scope; --thread
    // narrows to one thread and finds the vault in its worktree.
    let projectId = flags.project ?? ctxProjectId ?? null;
    let worktree: string | null = null;
    let threadTitle: string | null = null;
    if (flags.thread) {
      const thread = await bb.sdk.threads.get({ threadId: flags.thread });
      projectId ??= thread.projectId;
      threadTitle = thread.title ?? null;
      if (thread.environmentId) {
        const environment = await bb.sdk.environments.get({ environmentId: thread.environmentId });
        worktree = environment.path;
      }
    }
    if (!projectId) {
      return { exitCode: 1, stderr: "murk: cannot resolve a project — pass --project <projectId>" };
    }

    let vaultPath = await vaultOverride();
    if (!vaultPath && worktree && existsSync(path.join(worktree, ".murk"))) {
      vaultPath = path.join(worktree, ".murk");
    }
    if (!vaultPath && cwd && existsSync(path.join(cwd, ".murk"))) {
      vaultPath = path.join(cwd, ".murk");
    }
    if (!vaultPath) {
      return {
        exitCode: 1,
        stderr: "murk: no vault found — run from a directory containing .murk, or set the plugin's vaultPath setting",
      };
    }
    if (!existsSync(vaultPath)) {
      return { exitCode: 1, stderr: `murk: vault not found at ${vaultPath}` };
    }
    vaultPath = canonicalVault(vaultPath);

    // Minting saves the vault. On a pre-0.14 vault that save is its format
    // upgrade, which belongs on the default branch, committed — not left
    // uncommitted on whichever branch this thread is on.
    const format = readVaultFormat(vaultPath);
    if (format.legacy && !flags.upgrade) {
      const checkout = await vaultCheckout(vaultPath);
      return { exitCode: 1, stderr: `murk: ${legacyUpgradeRefusal(vaultPath, format, checkout, "minting a grant")}` };
    }

    const operatorKey = resolveOperatorKey(keyFile);

    const id = store.newGrantId();
    const murkName = `bb-${id}`;
    const keyFilePath = path.join(agentKeysDir(), `${id}.key`);
    const { expiresAt } = await mintGrant({
      vaultPath,
      name: murkName,
      keys: flags.keys,
      ttl: flags.ttl,
      keyFilePath,
      operatorKey,
    });
    const grant = store.create({
      id,
      murkName,
      projectId,
      threadId: flags.thread,
      keys: flags.keys,
      reveal: flags.reveal,
      vaultPath,
      keyPath: keyFilePath,
      expiresAt,
    });

    const now = new Date();
    const { keys } = grant;
    const value = keys.length > 1 ? "values" : "value";
    const delivery = grant.reveal
      ? `murk_get returns the ${value} inline while reveal grants are allowed`
      : `murk_get writes ${grant.threadId ? `${deliveryFilename(grant.threadId)} in the thread's` : ".murk-<thread id>.env in each agent's"} worktree, never inline`;
    return {
      exitCode: 0,
      stdout: [
        `Granted ${keys.length} ${keys.length === 1 ? "key" : "keys"} to ${scopeText(grant, threadTitle)}.`,
        "",
        row("Expires", formatWhen(grant.expiresAt, now)),
        ...keys.map((key, i) => row(i === 0 ? "Keys" : "", key)),
        row("Delivery", delivery),
        row("Vault", tildePath(grant.vaultPath)),
        "",
        `Revoke early: bb murk grant revoke ${grant.id}`,
      ].join("\n"),
    };
  }

  /**
   * `fromThread`: the call came from a bb thread. A thread does not see
   * REVOKE-PENDING or FORGOTTEN grants: both may still be live in the vault,
   * and that tells an agent a copied key still reads it. Not a security
   * boundary: like the mint and revoke refusal, it keys on the thread id the
   * bb CLI reports.
   */
  async function cliList(includeRevoked: boolean, fromThread: boolean): Promise<{ exitCode: number; stdout: string }> {
    const grants = store
      .list({ includeRevoked })
      .filter((grant) => !fromThread || grant.revokedAt || (!grant.revokePendingAt && !grant.forgottenAt));
    if (grants.length === 0) {
      const mint = fromThread ? "" : "\nMint one with: bb murk grant mint --keys KEY[,KEY…] [--thread <threadId>]";
      return { exitCode: 0, stdout: `No grants.${mint}` };
    }
    // Titles are looked up live: a deleted thread, or one bb cannot find, shows its id alone.
    const titles = new Map<string, string | null>();
    await Promise.all(
      [...new Set(grants.flatMap((grant) => (grant.threadId ? [grant.threadId] : [])))].map(async (threadId) => {
        try {
          titles.set(threadId, (await bb.sdk.threads.get({ threadId })).title ?? null);
        } catch {
          titles.set(threadId, null);
        }
      }),
    );
    const now = new Date();
    // Grants that need you come first; the store's order holds within a status.
    const order = ["REVOKE-PENDING", "FORGOTTEN (vault not revoked)", "active", "EXPIRED", "revoked"];
    const listed = grants
      .map((grant) => ({
        grant,
        status: grant.revokedAt
          ? "revoked"
          : grant.forgottenAt
            ? "FORGOTTEN (vault not revoked)"
            : grant.revokePendingAt
              ? "REVOKE-PENDING"
              : isExpired(grant.expiresAt, now)
                ? "EXPIRED"
                : "active",
      }))
      .sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
    const blocks = listed.map(({ grant, status }) => {
      const vaultRevoke = `murk agent revoke ${shellQuote(grant.murkName)} --vault ${shellQuote(grant.vaultPath)}`;
      const next: Record<string, string> = {
        "REVOKE-PENDING": `may still be live in the vault; fix the cause and run bb murk grant revoke ${grant.id}`,
        "FORGOTTEN (vault not revoked)": `never revoked in a vault; revoke it there with ${vaultRevoke}`,
        EXPIRED: `still listed in the vault; bb murk grant revoke ${grant.id} removes it`,
      };
      return [
        `${grant.id}  ${status}  ${scopeText(grant, grant.threadId ? (titles.get(grant.threadId) ?? null) : null)}`,
        grant.revokedAt
          ? row("Revoked", formatWhen(grant.revokedAt, now))
          : row(isExpired(grant.expiresAt, now) ? "Expired" : "Expires", formatWhen(grant.expiresAt, now)),
        ...wrappedRows("Keys", grant.keys),
        row("Delivery", grant.reveal ? "inline (reveal grant)" : "file only"),
        row("Vault", tildePath(grant.vaultPath)),
        ...(next[status] ? [row("Next", next[status])] : []),
      ].join("\n");
    });
    return { exitCode: 0, stdout: blocks.join("\n\n") };
  }

  /**
   * Runs one revoke of grant `id` at a time. Without this, two concurrent
   * revokes both run murk; the second finds the grant already gone and
   * reports that it may still be live in the vault.
   */
  const revokesInFlight = new Map<string, Promise<unknown>>();
  async function serializedRevoke<T>(id: string, run: () => Promise<T>): Promise<T> {
    const result = (revokesInFlight.get(id) ?? Promise.resolve()).then(run, run);
    const settled = result.catch(() => {});
    revokesInFlight.set(id, settled);
    try {
      return await result;
    } finally {
      if (revokesInFlight.get(id) === settled) revokesInFlight.delete(id);
    }
  }

  async function cliRevoke(id: string, forget: boolean): Promise<{ exitCode: number; stdout?: string; stderr?: string }> {
    const grant = store.get(id);
    if (!grant) return { exitCode: 1, stderr: `murk: no grant ${id}` };
    if (grant.revokedAt) return { exitCode: 0, stdout: `Grant ${id} is already revoked.` };
    const vaultRevoke = `murk agent revoke ${shellQuote(grant.murkName)} --vault ${shellQuote(grant.vaultPath)}`;
    if (forget) {
      if (grant.forgottenAt) {
        return {
          exitCode: 0,
          stdout: [
            `Grant ${id} (${grant.murkName}) is already forgotten here. Nothing was revoked in a vault.`,
            "",
            "To revoke it in the vault, run either:",
            `  bb murk grant revoke ${id}`,
            `  ${vaultRevoke}`,
          ].join("\n"),
        };
      }
      // Clears local state only, for a grant no revoke can reach: its vault
      // file is gone for good, or you removed the grant from the vault
      // yourself. Never for an active grant: revoke that first.
      if (!grant.revokePendingAt && existsSync(grant.vaultPath)) {
        const state = isExpired(grant.expiresAt) ? "has expired but is not revoked" : "is active";
        return {
          exitCode: 1,
          stderr: `murk: grant ${id} ${state}, and its vault exists; run bb murk grant revoke ${id} without --forget`,
        };
      }
      rmSync(grant.keyPath, { force: true });
      // Forgotten, never revoked: list shows it, and a later revoke runs murk.
      store.markForgotten(id);
      return {
        exitCode: 0,
        stdout: [
          `Forgot grant ${id} (${grant.murkName}) here and deleted its key file. Nothing was revoked in a vault.`,
          "",
          "bb murk grant list shows it as FORGOTTEN (vault not revoked).",
          "The grant may still exist in this vault or any copy of it (another clone, a branch, git history).",
          "Revoke it there:",
          `  ${vaultRevoke}`,
          `  murk agent revoke ${shellQuote(grant.murkName)}    (run in any other copy)`,
        ].join("\n"),
      };
    }
    // Only murk can say the grant is gone from the vault. A vault that now
    // reads as pre-0.14 is not the one the grant was minted into (mint never
    // writes a grant into that format), and murk must not save it, so the
    // revoke stays pending until the vault is back.
    let vaultError: string | null = null;
    let legacy = false;
    try {
      legacy = readVaultFormat(grant.vaultPath).legacy;
    } catch {
      // unreadable or missing: murk reports it below
    }
    if (legacy) {
      vaultError = `${grant.vaultPath} is in the pre-0.14 format, which cannot hold this grant; restore the vault the grant was minted into`;
    } else {
      try {
        await revokeGrant(grant.vaultPath, grant.murkName, resolveOperatorKey((await settings.get()).keyFile));
      } catch (error) {
        vaultError = error instanceof Error ? error.message : String(error);
      }
    }
    // Delete the key file even when the vault write failed (a stale keyFile
    // setting, a vault that does not load): the plugin then cannot serve the
    // grant. But the grant stays live in the vault for any copy of its key,
    // so it is marked revoked only once murk removed it from the vault; until
    // then it is pending, and every retry runs the vault revoke again.
    rmSync(grant.keyPath, { force: true });
    if (vaultError) {
      store.markRevokePending(id);
      // One neutral hint, whatever murk printed: its output can carry text
      // that whoever writes the vault planted, and the vault file can be moved
      // by anyone who can write the worktree. Neither may steer the operator.
      // The cause (murk's report, or a path in the plugin's own message) is
      // written out by oneLine, so it stays on the first line and cannot forge
      // a line of the advice below.
      return {
        exitCode: 1,
        stderr: [
          `murk: grant ${id} (${grant.murkName}) may still be live in the vault: could not remove it: ${oneLine(vaultError)}`,
          "",
          "Done here: deleted its key file, so threads no longer get the grant from the plugin.",
          "A copy of that key can still read the vault.",
          ...(grant.forgottenAt
            ? [
                "This grant was forgotten here earlier (revoke --forget): that cleared only the plugin's own state;",
                "it was never revoked in a vault.",
              ]
            : []),
          "",
          "The first line ends with what murk reported; the plugin does not guess its cause. Next, either:",
          `  1. Fix the cause, then run: bb murk grant revoke ${id}`,
          `  2. Revoke it in the vault yourself: ${vaultRevoke}`,
          "",
          "If the vault file is missing, run git status in its checkout first: a moved or deleted file can be restored.",
          "Only if you removed the grant from the vault yourself, or the vault is gone for good:",
          `  bb murk grant revoke --forget ${id}`,
          "  This clears the grant here only. The grant stays in any copy of that vault.",
        ].join("\n"),
      };
    }
    store.markRevoked(id);
    return {
      exitCode: 0,
      stdout: [
        `Revoked grant ${id} (${grant.murkName}) and deleted its key file.`,
        "",
        "A copy of the grant key can still read older versions of the vault in git history.",
        `Rotate the ${grant.keys.length === 1 ? "key" : "keys"} it covered:`,
        ...grant.keys.map((key) => `  murk rotate --vault ${shellQuote(grant.vaultPath)} ${shellQuote(key)}`),
      ].join("\n"),
    };
  }

  // The murk CLI is required for minting, revocation, and the schema; surface
  // its absence as a configuration problem instead of failing per call.
  void runMurk(["--version"]).catch(() => {
    bb.status.needsConfiguration("The murk CLI is not on the bb server's PATH — install murk, then reload the plugin.");
  });

  // Warm the local-host gate so the first thread resolution after load
  // already knows the primary host (bb binds bb.sdk before loading plugins).
  void primaryHostId();

  // Start every provider as a murk agent context (see coverProviders). Not
  // awaited: during bb's boot the catalog answers only once every plugin has
  // loaded (or bb's 30 s settle timeout fires), so awaiting it here holds this
  // load until the loader times out.
  void coverProviders();

  bb.log.info("murk plugin loaded");
}
