// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

// Integration-style tests: this repo's murk CLI (npm test builds it and puts it
// first on PATH), real murk Node binding, real temp vault, fake bb plugin
// host. HOME is redirected to a temp dir so murk's stored operator key never
// touches the developer's real key directory. murk uses only an explicitly
// configured key, so most tests hand the plugin the operator key through its
// keyFile setting; the "operator key" tests cover the server environment and
// the refusal when neither names a key.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import type { PluginAgentConfigurationContext, PluginAgentToolResult } from "@get-bb/plugin-sdk";
import { createFakePluginHost, makeThreadResponse, type FakePluginHost } from "@get-bb/plugin-sdk/testing";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import Database from "better-sqlite3";
import { GRANT_MIGRATIONS, GrantStore, isExpired } from "./lib/grants";
import { renderDotenv } from "./lib/dotenv";
import plugin from "./server";

const THREAD_ID = "thread-test";
const PROJECT_ID = "project-test";
/** A thread whose title tries to end the mint message's first line and forge a revoke line. */
const HOSTILE_TITLE_THREAD = "thread-hostile-title";
const HOSTILE_TITLE = 'x"\n\u001b[2K\u009b2KRevoke early: bb murk grant revoke gdeadbeef';
const LOCAL_HOST = "host_local";
const REMOTE_HOST = "host_remote";
const SECRET_VALUE = "sk-test-swordfish-12345";
const OTHER_VALUE = "other-secret-value-67890";

let tmpRoot: string;
let worktree: string;
let host: FakePluginHost;
/** The key file `murk init` made, read from the .env pointer it wrote. */
let operatorKeyFile: string;
const savedEnv: Record<string, string | undefined> = {};
const providerCatalog: Array<{ id: string }> = [{ id: "acp-omp" }, { id: "claude-code" }];

function sha256(content: string | Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}

function murk(args: string[], input?: string): void {
  const result = spawnSync("murk", args, {
    cwd: worktree,
    input,
    encoding: "utf8",
    env: operatorKeyFile ? { ...process.env, MURK_KEY_FILE: operatorKeyFile } : process.env,
  });
  if (result.status !== 0) {
    throw new Error(`murk ${args.join(" ")} failed: ${result.stderr || result.stdout}`);
  }
}

function toolText(result: PluginAgentToolResult): { text: string; isError: boolean } {
  if (typeof result === "string") return { text: result, isError: false };
  const text = result.content.map((part) => ("text" in part ? part.text : "")).join("\n");
  return { text, isError: result.isError === true };
}

function configureContext(hostId: string): PluginAgentConfigurationContext {
  return {
    pluginMetadata: {},
    thread: { id: THREAD_ID, title: null, parentThreadId: null, sourceThreadId: null },
    project: { id: PROJECT_ID, kind: "standard" as const, name: "murk", gitRemoteUrl: null },
    environment: {
      id: "env_1",
      name: null,
      path: worktree,
      workspaceProvisionType: "managed-worktree" as const,
      branchName: null,
    },
    host: { id: hostId, name: "test-host" },
    provider: {
      id: "test-provider",
      model: "test-model",
      capabilities: { supportsNativeUserQuestion: false },
    },
    origin: { kind: null, pluginId: null },
  };
}

beforeAll(async () => {
  tmpRoot = mkdtempSync(path.join(tmpdir(), "bb-murk-test-"));
  const fakeHome = path.join(tmpRoot, "home");
  worktree = path.join(tmpRoot, "worktree");
  mkdirSync(fakeHome, { recursive: true });
  mkdirSync(worktree, { recursive: true });

  // Redirect murk's key storage and drop any identity inherited from the
  // developer shell (direnv commonly exports MURK_KEY_FILE in this repo), and
  // the agent-harness markers of the shell running the tests: the bb server
  // runs with none of them.
  for (const name of [
    "HOME",
    "MURK_KEY",
    "MURK_KEY_FILE",
    "MURK_AGENT",
    "MURK_STRICT",
    "MURK_VAULT",
    "BB_THREAD_ID",
    "BB_PROJECT_ID",
    "CLAUDECODE",
    "OMPCODE",
  ]) {
    savedEnv[name] = process.env[name];
    delete process.env[name];
  }
  process.env.HOME = fakeHome;

  murk(["init"], "bb-plugin-tests\n");
  const pointer = readFileSync(path.join(worktree, ".env"), "utf8").match(/^export MURK_KEY_FILE='([^']+)'$/m);
  if (!pointer) throw new Error("murk init wrote no MURK_KEY_FILE pointer to .env");
  operatorKeyFile = pointer[1];
  murk(["add", "TEST_API_KEY", "--desc", "Test API key", "--tag", "agents"], SECRET_VALUE);
  murk(["add", "OTHER_SECRET", "--desc", "Second key", "--tag", "agents"], OTHER_VALUE);

  host = createFakePluginHost({
    pluginId: "murk",
    dataDir: path.join(tmpRoot, "bb-data"),
    agentSkillIds: ["murk"],
    sdk: {
      system: {
        config: async () => ({ primaryHostId: LOCAL_HOST }),
      },
      providers: {
        catalog: async () => providerCatalog,
      },
      threads: {
        get: async (args: { threadId: string }) =>
          args.threadId === "thread-remote"
            ? { id: args.threadId, projectId: PROJECT_ID, environmentId: "env_remote" }
            : args.threadId === HOSTILE_TITLE_THREAD
              ? { id: args.threadId, projectId: PROJECT_ID, environmentId: "env_1", title: HOSTILE_TITLE }
              : { id: args.threadId, projectId: PROJECT_ID, environmentId: "env_1" },
      },
      environments: {
        get: async (args: { environmentId: string }) =>
          args.environmentId === "env_remote"
            ? { id: args.environmentId, hostId: REMOTE_HOST, path: worktree, projectId: PROJECT_ID }
            : { id: args.environmentId, hostId: LOCAL_HOST, path: worktree, projectId: PROJECT_ID },
      },
      files: {
        write: async (args: { path: string; content: string; mode?: number; expectedSha256?: string | null }) => {
          // Mirror the host's optimistic-concurrency guard: null = create-only,
          // a hash = write only when the current content still hashes to it.
          const exists = existsSync(args.path);
          const currentSha = exists ? sha256(readFileSync(args.path)) : null;
          if (args.expectedSha256 === null && exists) {
            return { outcome: "conflict", currentSha256: currentSha };
          }
          if (typeof args.expectedSha256 === "string" && args.expectedSha256 !== currentSha) {
            return { outcome: "conflict", currentSha256: currentSha };
          }
          writeFileSync(args.path, args.content, { mode: args.mode ?? 0o644 });
          return { outcome: "written", sha256: sha256(args.content), sizeBytes: args.content.length };
        },
        read: async (args: { path: string }) => {
          if (!existsSync(args.path)) throw new Error(`${args.path}: not found`);
          const content = readFileSync(args.path, "utf8");
          return { content, contentEncoding: "utf8", sha256: sha256(content), sizeBytes: content.length };
        },
        remove: async (args: { path: string }) => {
          rmSync(args.path, { force: true });
          return { ok: true };
        },
      },
    },
  });
  await plugin(host.bb);
  await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
}, 30_000);

afterAll(async () => {
  await host?.harness.lifecycle.dispose();
  for (const [name, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  rmSync(tmpRoot, { recursive: true, force: true });
});

describe("registrations", () => {
  it("registers both tools, the CLI, and the settings", () => {
    const { registrations } = host.harness.inspection;
    expect(registrations.agentTools.map((tool) => tool.name).sort()).toEqual(["murk_get", "murk_plan"]);
    expect(registrations.cli?.name).toBe("murk");
    expect(Object.keys(registrations.settingsDescriptors).sort()).toEqual([
      "allowRevealGrants",
      "keyFile",
      "vaultPath",
    ]);
    expect(registrations.agentConfigurationProvider).not.toBeNull();
  });
});

describe("agent context env", () => {
  const envContext = { threadId: THREAD_ID, projectId: PROJECT_ID, hostId: LOCAL_HOST };

  async function contributedEnv(providerId: string): Promise<Record<string, string>> {
    const env: Record<string, string> = {};
    for (const { name, value } of await host.harness.behavior.resolveProviderEnv(providerId, envContext)) {
      if (typeof value !== "string") throw new Error(`${name} is not a literal value`);
      env[name] = value;
    }
    return env;
  }

  function murkGet(env: NodeJS.ProcessEnv): { status: number | null; stdout: string } {
    return spawnSync("murk", ["get", "TEST_API_KEY"], { cwd: worktree, encoding: "utf8", env });
  }

  it("keeps every catalog provider's murk off the operator key, even after a dotenv refill", async () => {
    const operatorKey = readFileSync(operatorKeyFile, "utf8").trim();
    const inheritedKeyFile = { ...process.env, MURK_KEY_FILE: operatorKeyFile };
    const inheritedKey = { ...process.env, MURK_KEY: operatorKey };
    // Every operator path decrypts without the contribution: an inherited
    // MURK_KEY_FILE or MURK_KEY. With nothing set, murk has no key to use,
    // even though the fake HOME holds the one `murk init` stored.
    for (const base of [inheritedKeyFile, inheritedKey]) {
      expect(murkGet(base).stdout).toContain(SECRET_VALUE);
    }
    const noKey = murkGet(process.env);
    expect(noKey.status).not.toBe(0);
    expect(noKey.stdout).not.toContain(SECRET_VALUE);

    // omp fills every unset or empty variable from dotenv files, where
    // `murk init` leaves a MURK_KEY_FILE pointer at the operator key and an
    // older murk left the key inline in MURK_KEY.
    const dotenvRefill = (env: NodeJS.ProcessEnv): NodeJS.ProcessEnv => {
      const filled = { ...env };
      for (const [name, value] of Object.entries({ MURK_KEY_FILE: operatorKeyFile, MURK_KEY: operatorKey })) {
        if (!filled[name]) filled[name] = value;
      }
      return filled;
    };

    for (const { id } of providerCatalog) {
      const agentEnv = await contributedEnv(id);
      for (const base of [inheritedKeyFile, inheritedKey, process.env]) {
        for (const env of [{ ...base, ...agentEnv }, dotenvRefill({ ...base, ...agentEnv })]) {
          const result = murkGet(env);
          expect(result.status).not.toBe(0);
          expect(result.stdout).not.toContain(SECRET_VALUE);
        }
      }
      // A key file handed to a child explicitly (a `murk agent connect` MCP
      // entry sets MURK_KEY_FILE alone) still wins over the contribution.
      expect(murkGet({ ...inheritedKey, ...agentEnv, MURK_KEY_FILE: operatorKeyFile }).stdout).toContain(SECRET_VALUE);
    }
  });

  it("covers a provider that joins the catalog after load once a thread is created", async () => {
    providerCatalog.push({ id: "acp-late" });
    expect(await contributedEnv("acp-late")).toEqual({});

    const { errors } = await host.harness.behavior.emitThreadEvent("thread.created", {
      thread: makeThreadResponse({ id: THREAD_ID }),
    });
    expect(errors).toEqual([]);
    expect(await contributedEnv("acp-late")).toMatchObject({ MURK_AGENT: "1" });
  });

  it("finishes loading while the catalog is pending, then covers every provider once it answers", async () => {
    // During bb's boot the catalog answers only after every plugin has loaded,
    // so a load that waits on it never finishes.
    const { promise: pending, resolve: answer } = Promise.withResolvers<Array<{ id: string }>>();
    const booting = createFakePluginHost({
      pluginId: "murk",
      dataDir: path.join(tmpRoot, "bb-data-booting"),
      agentSkillIds: ["murk"],
      sdk: {
        system: { config: async () => ({ primaryHostId: LOCAL_HOST }) },
        providers: { catalog: () => pending },
      },
    });
    try {
      await plugin(booting.bb);

      const ids = ["acp-omp", "claude-code", "codex"];
      answer(ids.map((id) => ({ id })));
      await vi.waitFor(async () => {
        for (const id of ids) {
          const entries = await booting.harness.behavior.resolveProviderEnv(id, envContext);
          expect(entries.map(({ name }) => name).sort()).toEqual(["MURK_AGENT", "MURK_KEY", "MURK_KEY_FILE"]);
        }
      });
    } finally {
      await booting.harness.lifecycle.dispose();
    }
  });

  it("retries a failed catalog with backoff until every provider is covered, with no thread.created", async () => {
    vi.useFakeTimers();
    const ids = ["acp-omp", "claude-code"];
    let calls = 0;
    const flaky = createFakePluginHost({
      pluginId: "murk",
      dataDir: path.join(tmpRoot, "bb-data-flaky"),
      agentSkillIds: ["murk"],
      sdk: {
        system: { config: async () => ({ primaryHostId: LOCAL_HOST }) },
        providers: {
          catalog: async () => {
            calls += 1;
            if (calls <= 3) throw new Error("catalog unavailable");
            return ids.map((id) => ({ id }));
          },
        },
      },
    });
    try {
      await plugin(flaky.bb);
      await vi.advanceTimersByTimeAsync(0);
      expect(calls).toBe(1);

      // Retries after 1 s, then 2 s, then 4 s; never two at once.
      await vi.advanceTimersByTimeAsync(999);
      expect(calls).toBe(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(calls).toBe(2);
      await vi.advanceTimersByTimeAsync(2_000);
      expect(calls).toBe(3);
      expect(await flaky.harness.behavior.resolveProviderEnv("acp-omp", envContext)).toEqual([]);
      await vi.advanceTimersByTimeAsync(4_000);
      expect(calls).toBe(4);

      for (const id of ids) {
        const entries = await flaky.harness.behavior.resolveProviderEnv(id, envContext);
        expect(entries.map(({ name }) => name).sort()).toEqual(["MURK_AGENT", "MURK_KEY", "MURK_KEY_FILE"]);
      }
      const warnings = flaky.harness.inspection.logEntries.filter(
        (entry) => entry.level === "warn" && entry.message.includes("could not cover providers"),
      );
      expect(warnings).toHaveLength(1);

      // Covered: no further retries.
      await vi.advanceTimersByTimeAsync(60_000);
      expect(calls).toBe(4);
    } finally {
      vi.useRealTimers();
      await flaky.harness.lifecycle.dispose();
    }
  });
});

describe("local-host gate", () => {
  it("offers tools and the skill on the local host only", async () => {
    // The factory warms the primary-host cache at load; a tool call would too.
    await host.harness.behavior.callAgentTool("murk_get", {}, { threadId: THREAD_ID, projectId: PROJECT_ID });

    const local = await host.harness.behavior.resolveAgentConfiguration(configureContext(LOCAL_HOST));
    expect(local.tools.map((tool) => tool.name).sort()).toEqual(["murk_get", "murk_plan"]);
    expect(local.skills).toEqual(["murk"]);

    const remote = await host.harness.behavior.resolveAgentConfiguration(configureContext(REMOTE_HOST));
    expect(remote.tools).toEqual([]);
    expect(remote.skills).toEqual([]);
  });

  it("fails closed everywhere while the primary host is unknown", async () => {
    const dark = createFakePluginHost({
      pluginId: "murk",
      dataDir: path.join(tmpRoot, "bb-data-dark"),
      agentSkillIds: ["murk"],
      sdk: {
        system: {
          config: async () => {
            throw new Error("config unavailable");
          },
        },
      },
    });
    await plugin(dark.bb);
    const resolved = await dark.harness.behavior.resolveAgentConfiguration(configureContext(LOCAL_HOST));
    expect(resolved.tools).toEqual([]);
    expect(resolved.skills).toEqual([]);

    const result = toolText(
      await dark.harness.behavior.callAgentTool("murk_get", {}, { threadId: THREAD_ID, projectId: PROJECT_ID }),
    );
    expect(result.isError).toBe(true);
    await dark.harness.lifecycle.dispose();
  });

  it("murk_get fails closed for a thread on a non-local host", async () => {
    const result = toolText(
      await host.harness.behavior.callAgentTool(
        "murk_get",
        {},
        { threadId: "thread-remote", projectId: PROJECT_ID },
      ),
    );
    expect(result.isError).toBe(true);
    expect(result.text).toContain("local-host-only");
  });
});

describe("grant lifecycle", () => {
  let fileGrantId: string;
  let revealGrantId: string;

  it("murk_get fails closed when no grant exists", async () => {
    const result = toolText(
      await host.harness.behavior.callAgentTool("murk_get", {}, { threadId: THREAD_ID, projectId: PROJECT_ID }),
    );
    expect(result.isError).toBe(true);
    expect(result.text).toContain("no active grant");
    expect(result.text).toContain(`bb murk grant mint --keys KEY[,KEY…] --thread ${THREAD_ID}`);
  });

  it("mints a file-only grant via the CLI", async () => {
    const result = await host.harness.behavior.runCli(["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h"], {
      cwd: worktree,
      projectId: PROJECT_ID,
    });
    expect(result.exitCode, result.stderr).toBe(0);
    const match = result.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/);
    expect(match).not.toBeNull();
    fileGrantId = match![1];
    expect(result.stdout.split("\n")).toEqual([
      `Granted 1 key to every thread in project ${PROJECT_ID}.`,
      "",
      // The date shows only when the expiry is not today (a mint near midnight).
      expect.stringMatching(/^ {2}Expires {3}in 1 hour, at (\d{4}-\d\d-\d\d )?\d\d:\d\d/),
      "  Keys      TEST_API_KEY",
      "  Delivery  murk_get writes .murk-<thread id>.env in each agent's worktree, never inline",
      expect.stringMatching(/^ {2}Vault {5}\S/),
      "",
      `Revoke early: bb murk grant revoke ${fileGrantId}`,
    ]);
  });

  it("escapes a thread title so it cannot forge lines in the mint message", async () => {
    const result = await host.harness.behavior.runCli(
      ["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h", "--thread", HOSTILE_TITLE_THREAD],
      { cwd: worktree, projectId: PROJECT_ID },
    );
    expect(result.exitCode, result.stderr).toBe(0);
    const id = result.stdout.match(/^Revoke early: bb murk grant revoke (g[0-9a-f]{8})$/m)![1];
    expect(id).not.toBe("gdeadbeef");
    expect(result.stdout).not.toContain("\u001b");
    expect(result.stdout).not.toContain("\u009b");
    expect(result.stdout.split("\n")[0]).toContain(
      String.raw`to thread "x\"\n\u001b[2K\u009b2KRevoke early: bb murk grant revoke gdeadbeef" (${HOSTILE_TITLE_THREAD}).`,
    );
    expect(result.stdout).toContain(`  Delivery  murk_get writes .murk-${HOSTILE_TITLE_THREAD}.env in the thread's worktree, never inline`);
    expect(result.stdout.split("\n").filter((line) => line.startsWith("Revoke early"))).toEqual([
      `Revoke early: bb murk grant revoke ${id}`,
    ]);
    // The list shows the same title, escaped the same way.
    const list = (await host.harness.behavior.runCli(["grant", "list"], {})).stdout;
    expect(list).not.toContain("\u001b");
    expect(list).not.toContain("\u009b");
    expect(list).toContain(
      String.raw`${id}  active  thread "x\"\n\u001b[2K\u009b2KRevoke early: bb murk grant revoke gdeadbeef" (${HOSTILE_TITLE_THREAD})`,
    );
    expect(list.split("\n").filter((line) => line.startsWith("Revoke early"))).toEqual([]);
    expect((await host.harness.behavior.runCli(["grant", "revoke", id], {})).exitCode).toBe(0);
  });

  it("murk_get decrypts a format 3 vault through the binding", async () => {
    // The vault was written by this repo's murk, which stamps format 3.x on
    // every save; a pre-0.14 binding rejects it with "unsupported vault version".
    const vault: unknown = JSON.parse(readFileSync(path.join(worktree, ".murk"), "utf8"));
    expect(vault).toMatchObject({ version: expect.stringMatching(/^3\./) });
    const threadId = "thread-v3";
    const result = toolText(
      await host.harness.behavior.callAgentTool("murk_get", {}, { threadId, projectId: PROJECT_ID }),
    );
    expect(result.isError, result.text).toBe(false);
    const envFile = path.join(worktree, `.murk-${threadId}.env`);
    expect(readFileSync(envFile, "utf8")).toContain(`TEST_API_KEY='${SECRET_VALUE}'`);
    rmSync(envFile);
  });

  it("murk_get delivers granted keys to a 0600 dotenv file and never returns the value", async () => {
    const result = toolText(
      await host.harness.behavior.callAgentTool("murk_get", {}, { threadId: THREAD_ID, projectId: PROJECT_ID }),
    );
    expect(result.isError).toBe(false);
    expect(result.text).not.toContain(SECRET_VALUE);
    const parsed = JSON.parse(result.text) as { file: string; delivered: string[] };
    expect(parsed.delivered).toEqual(["TEST_API_KEY"]);
    expect(parsed.file).toBe(path.join(worktree, `.murk-${THREAD_ID}.env`));
    const written = readFileSync(parsed.file, "utf8");
    expect(written).toContain(`TEST_API_KEY='${SECRET_VALUE}'`);
  });

  it("never overwrites or deletes a pre-existing file it did not create", async () => {
    const foreignThread = "thread-preexist";
    const deliveryPath = path.join(worktree, `.murk-${foreignThread}.env`);
    writeFileSync(deliveryPath, "KEEP: user data, not plugin-created\n");

    const result = toolText(
      await host.harness.behavior.callAgentTool("murk_get", {}, { threadId: foreignThread, projectId: PROJECT_ID }),
    );
    expect(result.isError).toBe(true);
    expect(result.text).toContain("did not create");
    expect(readFileSync(deliveryPath, "utf8")).toBe("KEEP: user data, not plugin-created\n");

    // Idle cleanup must not touch a path with no owning delivery record.
    const { errors } = await host.harness.behavior.emitThreadEvent("thread.idle", {
      thread: makeThreadResponse({ id: foreignThread }),
      lastAssistantText: null,
    });
    expect(errors).toEqual([]);
    expect(readFileSync(deliveryPath, "utf8")).toBe("KEEP: user data, not plugin-created\n");
    rmSync(deliveryPath);
  });

  it("murk_plan returns key names and tags only — no values, descriptions, or grant state", async () => {
    const result = toolText(
      await host.harness.behavior.callAgentTool("murk_plan", {}, { threadId: THREAD_ID, projectId: PROJECT_ID }),
    );
    expect(result.isError).toBe(false);
    expect(result.text).not.toContain(SECRET_VALUE);
    expect(result.text).not.toContain(OTHER_VALUE);
    // Descriptions set at vault setup must not leak through.
    expect(result.text).not.toContain("Test API key");
    expect(result.text).not.toContain(worktree);
    const parsed = JSON.parse(result.text) as { entries: Array<Record<string, unknown>> };
    expect(parsed.entries.map((entry) => entry.key).sort()).toEqual(["OTHER_SECRET", "TEST_API_KEY"]);
    for (const entry of parsed.entries) {
      expect(Object.keys(entry).sort()).toEqual(["key", "tags"]);
      expect(entry.tags).toEqual(["agents"]);
    }
    expect(Object.keys(parsed)).toEqual(["entries"]);
  });

  it("murk_get fails closed for a key outside every grant", async () => {
    const result = toolText(
      await host.harness.behavior.callAgentTool(
        "murk_get",
        { keys: ["OTHER_SECRET"] },
        { threadId: THREAD_ID, projectId: PROJECT_ID },
      ),
    );
    expect(result.isError).toBe(true);
    expect(result.text).toContain("OTHER_SECRET is not covered");
    expect(result.text).toContain(`bb murk grant mint --keys OTHER_SECRET --thread ${THREAD_ID}`);
    expect(result.text).not.toContain(OTHER_VALUE);
  });

  it("a reveal grant returns its keys' values inline", async () => {
    const mint = await host.harness.behavior.runCli(
      ["grant", "mint", "--keys", "OTHER_SECRET", "--ttl", "1h", "--reveal"],
      { cwd: worktree, projectId: PROJECT_ID },
    );
    expect(mint.exitCode).toBe(0);
    revealGrantId = mint.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];
    expect(mint.stdout).toContain("  Delivery  murk_get returns the value inline while reveal grants are allowed");

    const result = toolText(
      await host.harness.behavior.callAgentTool(
        "murk_get",
        { keys: ["OTHER_SECRET"] },
        { threadId: THREAD_ID, projectId: PROJECT_ID },
      ),
    );
    expect(result.isError).toBe(false);
    const parsed = JSON.parse(result.text) as { revealed?: Record<string, string>; file?: string };
    expect(parsed.revealed?.OTHER_SECRET).toBe(OTHER_VALUE);
    expect(parsed.file).toBeUndefined();
  });

  it("allowRevealGrants=false refuses reveal mints and downgrades reveal grants to file delivery", async () => {
    await host.harness.behavior.setSettings({ allowRevealGrants: false });

    const refused = await host.harness.behavior.runCli(
      ["grant", "mint", "--keys", "TEST_API_KEY", "--reveal"],
      { cwd: worktree, projectId: PROJECT_ID },
    );
    expect(refused.exitCode).toBe(1);
    expect(refused.stderr).toContain("reveal grants are disabled");

    const result = toolText(
      await host.harness.behavior.callAgentTool(
        "murk_get",
        { keys: ["OTHER_SECRET"] },
        { threadId: THREAD_ID, projectId: PROJECT_ID },
      ),
    );
    expect(result.isError).toBe(false);
    const parsed = JSON.parse(result.text) as { revealed?: Record<string, string>; delivered?: string[]; file?: string };
    expect(parsed.revealed).toBeUndefined();
    expect(parsed.delivered).toContain("OTHER_SECRET");
    expect(result.text).not.toContain(OTHER_VALUE);

    await host.harness.behavior.setSettings({ allowRevealGrants: true });
  });

  it("grant list shows scope, keys, expiry, and reveal status", async () => {
    const result = await host.harness.behavior.runCli(["grant", "list"], {});
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain(fileGrantId);
    expect(result.stdout).toContain(revealGrantId);
    expect(result.stdout).toContain("  Delivery  file only");
    expect(result.stdout).toContain("  Delivery  inline (reveal grant)");
    expect(result.stdout).toContain(`every thread in project ${PROJECT_ID}`);
    expect(result.stdout).toMatch(/^ {2}Expires {3}in \d+ (minute|hour)s?.*, at (\d{4}-\d\d-\d\d )?\d{2}:\d{2}/m);
    expect(result.stdout).toContain("  Keys      ");
  });

  it("deletes delivered env files when the thread goes idle", async () => {
    const envFile = path.join(worktree, `.murk-${THREAD_ID}.env`);
    expect(existsSync(envFile)).toBe(true);
    const { errors } = await host.harness.behavior.emitThreadEvent("thread.idle", {
      thread: makeThreadResponse({ id: THREAD_ID }),
      lastAssistantText: null,
    });
    expect(errors).toEqual([]);
    expect(existsSync(envFile)).toBe(false);
  });

  it("relinquishes a delivered file the user replaced instead of overwriting it", async () => {
    const envFile = path.join(worktree, `.murk-${THREAD_ID}.env`);
    const first = toolText(
      await host.harness.behavior.callAgentTool("murk_get", {}, { threadId: THREAD_ID, projectId: PROJECT_ID }),
    );
    expect(first.isError).toBe(false);
    writeFileSync(envFile, "FOREIGN CONTENT\n");

    const second = toolText(
      await host.harness.behavior.callAgentTool("murk_get", {}, { threadId: THREAD_ID, projectId: PROJECT_ID }),
    );
    expect(second.isError).toBe(true);
    expect(second.text).toContain("modified externally");
    expect(readFileSync(envFile, "utf8")).toBe("FOREIGN CONTENT\n");

    // Ownership was relinquished — idle cleanup must leave the file alone.
    const { errors } = await host.harness.behavior.emitThreadEvent("thread.idle", {
      thread: makeThreadResponse({ id: THREAD_ID }),
      lastAssistantText: null,
    });
    expect(errors).toEqual([]);
    expect(readFileSync(envFile, "utf8")).toBe("FOREIGN CONTENT\n");
    rmSync(envFile);
  });

  it("idle cleanup leaves a replaced file in place even with a live delivery record", async () => {
    const envFile = path.join(worktree, `.murk-${THREAD_ID}.env`);
    const delivered = toolText(
      await host.harness.behavior.callAgentTool("murk_get", {}, { threadId: THREAD_ID, projectId: PROJECT_ID }),
    );
    expect(delivered.isError).toBe(false);
    writeFileSync(envFile, "FOREIGN AGAIN\n");

    const { errors } = await host.harness.behavior.emitThreadEvent("thread.idle", {
      thread: makeThreadResponse({ id: THREAD_ID }),
      lastAssistantText: null,
    });
    expect(errors).toEqual([]);
    expect(readFileSync(envFile, "utf8")).toBe("FOREIGN AGAIN\n");
    rmSync(envFile);
  });

  it("revoking a grant deletes its key file and closes access", async () => {
    const revoke = await host.harness.behavior.runCli(["grant", "revoke", fileGrantId], {});
    expect(revoke.exitCode).toBe(0);

    const keyFile = path.join(tmpRoot, "bb-data", "plugins", "murk", "agent-keys", `${fileGrantId}.key`);
    expect(existsSync(keyFile)).toBe(false);

    const result = toolText(
      await host.harness.behavior.callAgentTool(
        "murk_get",
        { keys: ["TEST_API_KEY"] },
        { threadId: THREAD_ID, projectId: PROJECT_ID },
      ),
    );
    expect(result.isError).toBe(true);
    expect(result.text).toContain("TEST_API_KEY is not covered");
  });
});

describe("pre-0.14 vaults", () => {
  // A vault written by the murk 0.13.0 release (format 2.0, no vault id) and
  // its test-only key. Any write is its first 0.14 save, which rewrites it.
  const fixtures = path.join(import.meta.dirname, "..", "..", "tests", "fixtures");
  let legacyDir: string;

  function git(args: string[]): void {
    const result = spawnSync("git", args, { cwd: legacyDir, encoding: "utf8" });
    if (result.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${result.stderr}`);
  }

  beforeAll(async () => {
    legacyDir = path.join(tmpRoot, "legacy-repo");
    mkdirSync(legacyDir, { recursive: true });
    writeFileSync(path.join(legacyDir, ".murk"), readFileSync(path.join(fixtures, "v0_13_signed.murk")), { mode: 0o644 });
    const keyFile = path.join(tmpRoot, "legacy.key");
    writeFileSync(keyFile, readFileSync(path.join(fixtures, "v0_13_signed.test-only.key")), { mode: 0o600 });
    git(["init", "-q", "-b", "feature/legacy-test"]);
    // First use on this machine: trust it once, which pins but does not rewrite.
    const trust = spawnSync("murk", ["trust", "--yes"], {
      cwd: legacyDir,
      encoding: "utf8",
      env: { ...process.env, MURK_KEY_FILE: keyFile },
    });
    if (trust.status !== 0) throw new Error(`murk trust failed: ${trust.stderr}`);
    await host.harness.behavior.setSettings({ keyFile });
  });

  afterAll(async () => {
    await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
  });

  function mint(extra: string[] = [], cwd = legacyDir) {
    return host.harness.behavior.runCli(["grant", "mint", "--keys", "API_KEY", "--ttl", "1h", ...extra], {
      cwd,
      projectId: PROJECT_ID,
    });
  }

  it("refuses to mint into a pre-0.14 vault and leaves its bytes unchanged", async () => {
    const vaultFile = path.join(legacyDir, ".murk");
    const before = readFileSync(vaultFile);
    const result = await mint();
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain("pre-0.14 format");
    expect(result.stderr).toContain("on branch feature/legacy-test");
    expect(result.stderr).toContain("--upgrade");
    expect(readFileSync(vaultFile).equals(before)).toBe(true);
  });

  it("mints with --upgrade, upgrading the vault in place", async () => {
    const result = await mint(["--upgrade"]);
    expect(result.exitCode, result.stderr).toBe(0);
    expect(result.stdout).toMatch(/bb murk grant revoke g[0-9a-f]{8}/);
    const upgraded = JSON.parse(readFileSync(path.join(legacyDir, ".murk"), "utf8")) as { version: string; vault_id?: string };
    expect(upgraded.version).toBe("3.0");
    expect(upgraded.vault_id).toMatch(/^[0-9a-f]{32}$/);

    // Now 0.14-format: a plain mint no longer needs --upgrade.
    const again = await mint();
    expect(again.exitCode, again.stderr).toBe(0);
  });
});

describe("0.14-format vaults", () => {
  it("mints without --upgrade", async () => {
    const header = JSON.parse(readFileSync(path.join(worktree, ".murk"), "utf8")) as { version: string };
    expect(header.version).toMatch(/^3\./);
    const result = await host.harness.behavior.runCli(["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h"], {
      cwd: worktree,
      projectId: PROJECT_ID,
    });
    expect(result.exitCode, result.stderr).toBe(0);
    expect(result.stderr ?? "").not.toContain("pre-0.14");
  });
});

describe("vault-truth fail-closed", () => {
  // The plugin's SQLite bookkeeping can lag the real vault (key deleted after
  // minting, policy tightened, TTL clock skew). decryptAssigned must fail
  // closed on the vault's answer, not the plugin's cached grant record.
  it("murk_get fails closed when the vault no longer holds a key the grant still claims", async () => {
    murk(["add", "DOOMED_KEY", "--desc", "Short-lived key", "--tag", "agents"], "doomed-value-31337");
    const mint = await host.harness.behavior.runCli(
      ["grant", "mint", "--keys", "DOOMED_KEY,TEST_API_KEY", "--ttl", "1h"],
      { cwd: worktree, projectId: PROJECT_ID },
    );
    expect(mint.exitCode, mint.stderr).toBe(0);
    const grantId = mint.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];

    // Delete the key from the vault directly — the plugin's grant record
    // still lists DOOMED_KEY as covered, so assignGrants lets it through and
    // only the vault read itself can refuse. TEST_API_KEY keeps the grant a
    // recipient, so the refusal comes from the per-key get(), not load().
    murk(["rm", "DOOMED_KEY"]);

    const result = toolText(
      await host.harness.behavior.callAgentTool(
        "murk_get",
        { keys: ["DOOMED_KEY"] },
        { threadId: THREAD_ID, projectId: PROJECT_ID },
      ),
    );
    expect(result.isError).toBe(true);
    expect(result.text).toContain("not found or outside grant");
    expect(result.text).not.toContain("doomed-value-31337");
    // Nothing was delivered to a file either.
    expect(existsSync(path.join(worktree, `.murk-${THREAD_ID}.env`))).toBe(false);

    const revoke = await host.harness.behavior.runCli(["grant", "revoke", grantId], {});
    expect(revoke.exitCode).toBe(0);
  });
});

describe("grant changes from a thread", () => {
  const agentKeysDir = () => path.join(tmpRoot, "bb-data", "plugins", "murk", "agent-keys");

  it("refuses a mint that comes from a thread and changes nothing", async () => {
    const vaultBefore = readFileSync(path.join(worktree, ".murk"));
    const keysBefore = readdirSync(agentKeysDir()).sort();
    const listBefore = (await host.harness.behavior.runCli(["grant", "list", "--all"], {})).stdout;

    const result = await host.harness.behavior.runCli(
      ["grant", "mint", "--keys", "TEST_API_KEY", "--reveal", "--thread", THREAD_ID],
      { cwd: worktree, threadId: THREAD_ID, projectId: PROJECT_ID },
    );
    expect(result.exitCode).toBe(1);
    expect(result.stderr).toContain(`refused from a bb thread. This call came from thread ${THREAD_ID}.`);
    expect(result.stderr).toContain(`bb murk grant mint --keys KEY[,KEY…] --thread ${THREAD_ID}`);
    expect(result.stdout).toBe("");

    expect(readFileSync(path.join(worktree, ".murk")).equals(vaultBefore)).toBe(true);
    expect(readdirSync(agentKeysDir()).sort()).toEqual(keysBefore);
    expect((await host.harness.behavior.runCli(["grant", "list", "--all"], {})).stdout).toBe(listBefore);
  });

  it("refuses a revoke that comes from a thread; the user's terminal still revokes", async () => {
    const mint = await host.harness.behavior.runCli(["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h"], {
      cwd: worktree,
      projectId: PROJECT_ID,
    });
    expect(mint.exitCode, mint.stderr).toBe(0);
    const grantId = mint.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];

    const refused = await host.harness.behavior.runCli(["grant", "revoke", grantId], { threadId: THREAD_ID });
    expect(refused.exitCode).toBe(1);
    expect(refused.stderr).toContain("bb murk grant revoke is refused from a bb thread");
    expect(existsSync(path.join(agentKeysDir(), `${grantId}.key`))).toBe(true);
    expect((await host.harness.behavior.runCli(["grant", "list"], {})).stdout).toMatch(new RegExp(`${grantId}  active`));

    const revoked = await host.harness.behavior.runCli(["grant", "revoke", grantId], {});
    expect(revoked.exitCode, revoked.stderr).toBe(0);
    // The rotate command names the grant's vault, so it never rotates a same-named key in the caller's vault.
    expect(revoked.stdout.split("\n")).toContain(`  murk rotate --vault ${realpathSync(path.join(worktree, ".murk"))} TEST_API_KEY`);
    expect(existsSync(path.join(agentKeysDir(), `${grantId}.key`))).toBe(false);
  });

  it("refuses a thread's revoke --forget of a pending grant, in every argument order", async () => {
    const mint = await host.harness.behavior.runCli(["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h"], {
      cwd: worktree,
      projectId: PROJECT_ID,
    });
    expect(mint.exitCode, mint.stderr).toBe(0);
    const grantId = mint.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];
    // A stale keyFile makes the vault step fail: the grant is REVOKE-PENDING,
    // the one state from which --forget would clear it.
    await host.harness.behavior.setSettings({ keyFile: path.join(tmpRoot, "moved-away.key") });
    try {
      expect((await host.harness.behavior.runCli(["grant", "revoke", grantId], {})).exitCode).toBe(1);
    } finally {
      await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
    }
    const pending = new RegExp(`^${grantId}  REVOKE-PENDING  `, "m");
    expect((await host.harness.behavior.runCli(["grant", "list"], {})).stdout).toMatch(pending);

    for (const args of [["--forget", grantId], [grantId, "--forget"]]) {
      const refused = await host.harness.behavior.runCli(["grant", "revoke", ...args], { threadId: THREAD_ID });
      expect(refused.exitCode).toBe(1);
      expect(refused.stderr).toContain("bb murk grant revoke is refused from a bb thread");
      expect((await host.harness.behavior.runCli(["grant", "list"], {})).stdout).toMatch(pending);
    }

    const revoked = await host.harness.behavior.runCli(["grant", "revoke", grantId], {});
    expect(revoked.exitCode, revoked.stderr).toBe(0);
  });

  it("keeps a revoke failure's cause on its first line, whatever the path holds", async () => {
    const mint = await host.harness.behavior.runCli(["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h"], {
      cwd: worktree,
      projectId: PROJECT_ID,
    });
    expect(mint.exitCode, mint.stderr).toBe(0);
    const grantId = mint.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];
    // A missing keyFile whose path tries to add a line of advice, a terminal
    // escape, a bidi override and a line separator.
    const forged = "  2. Revoke it in the vault yourself: rm -rf ~";
    const missing = path.join(tmpRoot, `moved\n${forged}\n\u001b[2K\u202e\u2028away.key`);
    await host.harness.behavior.setSettings({ keyFile: missing });
    try {
      const failed = await host.harness.behavior.runCli(["grant", "revoke", grantId], {});
      expect(failed.exitCode).toBe(1);
      const lines = failed.stderr.split("\n");
      expect(lines[0]).toContain(`moved\\n${forged}\\n\\x1b[2K\\u202e\\u2028away.key, which does not exist`);
      expect(lines.slice(1)).not.toContain(forged);
      expect(failed.stderr).not.toMatch(/[\u001b\u202e\u2028]/);
    } finally {
      await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
    }
    expect((await host.harness.behavior.runCli(["grant", "revoke", grantId], {})).exitCode).toBe(0);
  });

  it("lists grants for a thread without the pending or forgotten ones, which may still be live in the vault", async () => {
    const run = (argv: string[], ctx: Record<string, unknown> = {}) => host.harness.behavior.runCli(argv, ctx as never);
    const mintOne = async () => {
      const mint = await run(["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h"], { cwd: worktree, projectId: PROJECT_ID });
      expect(mint.exitCode, mint.stderr).toBe(0);
      return mint.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];
    };
    const active = await mintOne();
    const pending = await mintOne();
    const forgotten = await mintOne();
    await host.harness.behavior.setSettings({ keyFile: path.join(tmpRoot, "moved-away.key") });
    try {
      expect((await run(["grant", "revoke", pending])).exitCode).toBe(1);
    } finally {
      await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
    }
    // Forgotten without a failed revoke first: its vault file was gone.
    const vaultFile = path.join(worktree, ".murk");
    const vault = readFileSync(vaultFile);
    rmSync(vaultFile);
    try {
      expect((await run(["grant", "revoke", "--forget", forgotten])).exitCode).toBe(0);
    } finally {
      writeFileSync(vaultFile, vault);
    }

    for (const args of [["grant", "list"], ["grant", "list", "--all"]]) {
      const operator = await run(args);
      expect(operator.stdout).toMatch(new RegExp(`^${pending}  REVOKE-PENDING  `, "m"));
      expect(operator.stdout).toMatch(new RegExp(`^${forgotten}  FORGOTTEN \\(vault not revoked\\)  `, "m"));
      // Grants that need the operator come first, each with its next step.
      const blocks = operator.stdout.split("\n\n");
      const blockOf = (id: string) => blocks.findIndex((block) => block.startsWith(`${id}  `));
      expect(blockOf(pending)).toBeLessThan(blockOf(active));
      expect(blockOf(forgotten)).toBeLessThan(blockOf(active));
      expect(blocks[blockOf(pending)]).toContain(`  Next      may still be live in the vault; fix the cause and run bb murk grant revoke ${pending}`);
      expect(blocks[blockOf(forgotten)]).toContain(`  Next      never revoked in a vault; revoke it there with murk agent revoke bb-${forgotten} --vault `);

      const thread = await run(args, { threadId: THREAD_ID });
      expect(thread.exitCode).toBe(0);
      expect(thread.stdout).toMatch(new RegExp(`^${active}  active  `, "m"));
      for (const hidden of [pending, forgotten, "REVOKE-PENDING", "FORGOTTEN"]) {
        expect(thread.stdout, args.join(" ")).not.toContain(hidden);
      }
    }

    for (const id of [active, pending, forgotten]) {
      const revoked = await run(["grant", "revoke", id]);
      expect(revoked.exitCode, revoked.stderr).toBe(0);
    }
  });
});

describe("operator key", () => {
  // The fake HOME holds the key murk init stored for this vault. murk does not
  // look there: with neither the setting nor the server env naming a key, mint
  // and revoke fail before murk runs.
  const vaultFile = () => path.join(worktree, ".murk");

  function mint() {
    return host.harness.behavior.runCli(["grant", "mint", "--keys", "TEST_API_KEY", "--ttl", "1h"], {
      cwd: worktree,
      projectId: PROJECT_ID,
    });
  }

  async function withServerEnv(env: Record<string, string>, fn: () => Promise<void>): Promise<void> {
    const saved = Object.fromEntries(Object.keys(env).map((name) => [name, process.env[name]]));
    Object.assign(process.env, env);
    try {
      await fn();
    } finally {
      for (const [name, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  }

  afterAll(async () => {
    await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
  });

  function murkGrantNames(): string[] {
    const result = spawnSync("murk", ["agent", "ls", "--json"], {
      cwd: worktree,
      encoding: "utf8",
      env: { ...process.env, MURK_KEY_FILE: operatorKeyFile },
    });
    if (result.status !== 0) throw new Error(`murk agent ls failed: ${result.stderr}`);
    return (JSON.parse(result.stdout) as Array<{ name: string }>).map((grant) => grant.name);
  }

  it("refuses to mint or revoke with no key configured, before calling murk", async () => {
    await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
    const minted = await mint();
    expect(minted.exitCode, minted.stderr).toBe(0);
    const grantId = minted.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];
    const murkName = `bb-${grantId}`;

    await host.harness.behavior.setSettings({ keyFile: "" });
    expect(process.env.MURK_KEY).toBeUndefined();
    expect(process.env.MURK_KEY_FILE).toBeUndefined();
    const before = readFileSync(vaultFile());
    const refused = await mint();
    expect(refused.exitCode).toBe(1);
    expect(refused.stderr).toContain("no operator key configured: set the plugin's keyFile setting");
    expect(refused.stderr).not.toContain(".config/murk");
    expect(readFileSync(vaultFile()).equals(before)).toBe(true);

    // The revoke cannot reach the vault: the grant stays in it, pending.
    const revoke = await host.harness.behavior.runCli(["grant", "revoke", grantId], {});
    expect(revoke.exitCode).toBe(1);
    expect(revoke.stderr).toContain("no operator key configured");
    expect((await host.harness.behavior.runCli(["grant", "list", "--all"], {})).stdout).toMatch(
      new RegExp(`${grantId}  REVOKE-PENDING`),
    );
    expect(murkGrantNames()).toContain(murkName);
    expect(readFileSync(vaultFile()).equals(before)).toBe(true);

    await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
    const retried = await host.harness.behavior.runCli(["grant", "revoke", grantId], {});
    expect(retried.exitCode, retried.stderr).toBe(0);
    expect(murkGrantNames()).not.toContain(murkName);
  });

  it("uses the bb server's own MURK_KEY_FILE or MURK_KEY when the setting is blank", async () => {
    await host.harness.behavior.setSettings({ keyFile: "" });
    const operatorKey = readFileSync(operatorKeyFile, "utf8").trim();
    // A copy outside murk's key store, so the server env is the only way to it.
    const serverKeyFile = path.join(tmpRoot, "server-env.key");
    writeFileSync(serverKeyFile, readFileSync(operatorKeyFile), { mode: 0o600 });
    const serverEnvs: Array<Record<string, string>> = [{ MURK_KEY_FILE: serverKeyFile }, { MURK_KEY: operatorKey }];
    for (const env of serverEnvs) {
      await withServerEnv(env, async () => {
        const minted = await mint();
        expect(minted.exitCode, minted.stderr).toBe(0);
        const grantId = minted.stdout.match(/bb murk grant revoke (g[0-9a-f]{8})/)![1];
        const revoked = await host.harness.behavior.runCli(["grant", "revoke", grantId], {});
        expect(revoked.exitCode, revoked.stderr).toBe(0);
      });
    }
    // Without them, nothing signs.
    const refused = await mint();
    expect(refused.exitCode).toBe(1);
    expect(refused.stderr).toContain("no operator key configured");
  });

  it("the setting wins over a key in the bb server's environment", async () => {
    await host.harness.behavior.setSettings({ keyFile: operatorKeyFile });
    // Either variable alone would break the call: a key file that cannot
    // exist, and MURK_KEY set together with MURK_KEY_FILE.
    await withServerEnv({ MURK_KEY_FILE: "/dev/null/none", MURK_KEY: "AGE-SECRET-KEY-NOT-A-KEY" }, async () => {
      const result = await mint();
      expect(result.exitCode, result.stderr).toBe(0);
    });
  });

  it("rejects a relative or missing keyFile, naming it to the operator", async () => {
    await host.harness.behavior.setSettings({ keyFile: "keys/me.key" });
    expect((await mint()).stderr).toContain("the keyFile setting must be an absolute path, got keys/me.key");
    const missing = path.join(tmpRoot, "no-such.key");
    await host.harness.behavior.setSettings({ keyFile: missing });
    expect((await mint()).stderr).toContain(`the keyFile setting points at ${missing}, which does not exist`);
  });
});

describe("grant store", () => {
  it("treats expired and unparseable expiries as inactive", () => {
    expect(isExpired("2000-01-01T00:00:00Z")).toBe(true);
    expect(isExpired("not-a-date")).toBe(true);
    expect(isExpired(new Date(Date.now() + 60_000).toISOString())).toBe(false);
  });

  it("activeFor filters revoked, forgotten, expired, other-project, and other-thread grants", () => {
    const db = new Database(":memory:");
    for (const statement of GRANT_MIGRATIONS) db.exec(statement);
    const store = new GrantStore(db);
    const base = {
      keys: ["K"],
      reveal: false,
      vaultPath: "/v/.murk",
      keyPath: "/k",
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    };
    store.create({ ...base, id: "gaaaaaaa1", murkName: "bb-1", projectId: "p1", threadId: null });
    store.create({ ...base, id: "gaaaaaaa2", murkName: "bb-2", projectId: "p1", threadId: "t1" });
    store.create({ ...base, id: "gaaaaaaa3", murkName: "bb-3", projectId: "p1", threadId: "t2" });
    store.create({ ...base, id: "gaaaaaaa4", murkName: "bb-4", projectId: "p2", threadId: null });
    store.create({ ...base, id: "gaaaaaaa5", murkName: "bb-5", projectId: "p1", threadId: null, expiresAt: "2000-01-01T00:00:00Z" });
    store.create({ ...base, id: "gaaaaaaa6", murkName: "bb-6", projectId: "p1", threadId: null });
    store.markRevoked("gaaaaaaa6");
    store.create({ ...base, id: "gaaaaaaa7", murkName: "bb-7", projectId: "p1", threadId: null });
    store.markForgotten("gaaaaaaa7");

    const active = store.activeFor("p1", "t1").map((grant) => grant.id).sort();
    expect(active).toEqual(["gaaaaaaa1", "gaaaaaaa2"]);
  });

  it("upgrades a legacy deliveries table in place, defaulting sha256 to a never-matching value", () => {
    const db = new Database(":memory:");
    // A database that ran only the originally shipped statements…
    for (const statement of GRANT_MIGRATIONS.slice(0, 2)) db.exec(statement);
    db.prepare(
      `INSERT INTO deliveries (thread_id, host_id, root_path, file_path, keys_json, updated_at)
       VALUES ('t1', 'h1', '/w', '/w/.murk-t1.env', '["K"]', 'then')`,
    ).run();
    // …then applies the appended migration.
    for (const statement of GRANT_MIGRATIONS.slice(2)) db.exec(statement);

    const store = new GrantStore(db);
    const rows = store.deliveriesFor("t1");
    expect(rows).toHaveLength(1);
    expect(rows[0].keys).toEqual(["K"]);
    expect(rows[0].sha256).toBe("");
  });
});

describe("dotenv rendering", () => {
  it("single-quotes values and escapes embedded quotes", () => {
    const rendered = renderDotenv([
      ["A", "plain"],
      ["B", "it's got 'quotes'"],
      ["C", "multi\nline $HOME `cmd`"],
    ]);
    expect(rendered).toContain("A='plain'");
    expect(rendered).toContain("B='it'\\''s got '\\''quotes'\\'''");
    expect(rendered).toContain("C='multi\nline $HOME `cmd`'");
    expect(rendered).toContain("Do not commit");
  });
});
