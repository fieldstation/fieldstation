import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import { validateEvidenceBundle } from "@fieldstation/core";

import {
  CLAUDE_CODE_ADAPTER_ID,
  ClaudeCodeAdapter,
  CredentialBlindHarness,
  FIELDSTATION_MCP_TOOLS,
  FieldstationMcpServer,
  KeychainSecretStore,
  LibsecretStore,
  MemorySecretStore,
  OWN_AGENT_ADAPTER_ID,
  OwnAgentAdapter,
  SHOWN_IN_FRAME_EXPR,
  createDefaultExecutorRegistry,
  createSecretStore,
  loadAccessFromKeyring,
  runExecutorAdapter,
  saveAccessToKeyring,
  type AgentExecutorAdapter,
  type CdpEventListener,
  type CdpTransport,
  type CommandRunner,
} from "../src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-m23-test-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const HEAD_SHA = "a".repeat(40);

class SimpleMockTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  pageUrl = "about:blank";
  shownText = "Checkout total $0.00";
  pngBase64 = Buffer.from("clean-png-bytes").toString("base64");

  async send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
    if (method === "Target.createTarget") return { targetId: "tgt-1" };
    if (method === "Target.attachToTarget") return { sessionId: "sid-1" };
    if (method === "Page.navigate") {
      this.pageUrl = String(params.url ?? "about:blank");
      this.emit(
        "Network.responseReceived",
        { requestId: "r1", type: "Document", response: { url: this.pageUrl, status: 200 } },
        sessionId,
      );
      return { frameId: "f1" };
    }
    if (method === "Page.captureScreenshot") return { data: this.pngBase64 };
    if (method === "Network.getCookies") return { cookies: [] };
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression ?? "");
      if (expr === SHOWN_IN_FRAME_EXPR) return { result: { value: this.shownText } };
      if (expr.includes("querySelectorAll('meta')")) {
        return { result: { value: { url: this.pageUrl, contents: [HEAD_SHA] } } };
      }
      if (expr.includes("localStorage.length")) return { result: { value: [] } };
      if (expr.includes("document.querySelectorAll(\"a[href]")) {
        return { result: { value: { title: "App", url: this.pageUrl, text: "Hello", interactive: [] } } };
      }
    }
    return {};
  }

  on(method: string, listener: CdpEventListener, sessionId = "*"): void {
    const key = `${sessionId}:${method}`;
    const list = this.#listeners.get(key) ?? [];
    list.push(listener);
    this.#listeners.set(key, list);
  }

  emit(method: string, params: Record<string, unknown>, sessionId?: string): void {
    for (const fn of this.#listeners.get(`${sessionId ?? ""}:${method}`) ?? []) fn(params, sessionId);
    for (const fn of this.#listeners.get(`*:${method}`) ?? []) fn(params, sessionId);
  }

  async close(): Promise<void> {}
}

describe("OS keyring secret stores (keyring.ts)", () => {
  test("KeychainSecretStore pipes base64 secrets via stdin (never argv) and decodes on get", async () => {
    const calls: { cmd: string; args: readonly string[]; stdin?: string }[] = [];
    let storedB64 = "";
    const runner: CommandRunner = async (cmd, args, opts) => {
      calls.push({ cmd, args, ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}) });
      if (args[0] === "-i") {
        const m = /-w "([^"]+)"/.exec(opts?.stdin ?? "");
        storedB64 = m?.[1] ?? "";
        return { code: 0, stdout: "", stderr: "" };
      }
      if (args[0] === "find-generic-password") {
        return storedB64 === ""
          ? { code: 44, stdout: "", stderr: "not found" }
          : { code: 0, stdout: `${storedB64}\n`, stderr: "" };
      }
      if (args[0] === "delete-generic-password") {
        storedB64 = "";
        return { code: 0, stdout: "", stderr: "" };
      }
      return { code: 1, stdout: "", stderr: "unknown" };
    };

    const store = new KeychainSecretStore("/tmp/scope", runner);
    assert.equal(await store.get("slot:staging"), null);
    await store.set("slot:staging", "top-secret! value");
    // Secret must never appear in argv
    assert.equal(calls[1]!.args.join(" ").includes("top-secret"), false);
    assert.equal(await store.get("slot:staging"), "top-secret! value");
    await store.delete("slot:staging");
    assert.equal(await store.get("slot:staging"), null);

    await assert.rejects(() => store.set('bad"key', "v"), /quote, backslash, or line break/);
  });

  test("LibsecretStore pipes values via stdin and handles missing secret-tool", async () => {
    const stored = new Map<string, string>();
    const runner: CommandRunner = async (_cmd, args, opts) => {
      const key = args.at(-1)!;
      if (args[0] === "store") {
        stored.set(key, opts?.stdin ?? "");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (args[0] === "lookup") {
        return stored.has(key)
          ? { code: 0, stdout: stored.get(key)!, stderr: "" }
          : { code: 1, stdout: "", stderr: "" };
      }
      if (args[0] === "clear") {
        stored.delete(key);
        return { code: 0, stdout: "", stderr: "" };
      }
      return { code: 1, stdout: "", stderr: "err" };
    };

    const store = new LibsecretStore("acme", "secret-tool", runner);
    await store.set("slot:prod", "secret-val");
    assert.equal(await store.get("slot:prod"), "secret-val");
    await store.delete("slot:prod");
    assert.equal(await store.get("slot:prod"), null);

    const missingRunner: CommandRunner = async () => {
      const e = new Error("spawn secret-tool ENOENT") as NodeJS.ErrnoException;
      e.code = "ENOENT";
      throw e;
    };
    const missing = createSecretStore("acme", { platform: "linux", env: {}, runner: missingRunner });
    await assert.rejects(() => missing.get("k"), /not installed/);
  });

  test("saveAccessToKeyring and loadAccessFromKeyring round-trip AccessSettings cleanly", async () => {
    const mem = new MemorySecretStore();
    await saveAccessToKeyring(mem, "staging", {
      basicAuth: { username: "qa", password: "pw!" },
      headers: { "X-Key": "val" },
    });
    const loaded = await loadAccessFromKeyring(mem, "staging");
    assert.deepEqual(loaded, {
      basicAuth: { username: "qa", password: "pw!" },
      headers: { "X-Key": "val" },
    });
    await assert.rejects(() => loadAccessFromKeyring(mem, "../escape"), /Invalid credential slot/);
  });
});

describe("agent-agnostic credential-blind MCP server (mcp-server.ts)", () => {
  test("serves MCP JSON-RPC over stdio, enforces capture hash provenance, and seals valid bundle", async () => {
    const transport = new SimpleMockTransport();
    const harness = new CredentialBlindHarness({
      runId: "mcp-run-1",
      transport,
      allowedOrigins: ["https://staging.example.com"],
      access: { basicAuth: { username: "qa", password: "HiddenPassword!" } },
      expectedHeadSha: HEAD_SHA,
      now: () => "2026-12-18T11:00:00Z",
    });
    await harness.start();
    const server = new FieldstationMcpServer(harness);

    // 1. stdio JSON-RPC initialize + tools/list
    const input = new PassThrough();
    const output = new PassThrough();
    const lines: string[] = [];
    output.setEncoding("utf8").on("data", (chunk: string) => {
      for (const l of chunk.split("\n")) if (l.trim()) lines.push(l);
    });
    const serving = server.serveStdio(input, output);
    input.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "codex-cli", version: "1.0" } } })}\n`,
    );
    input.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`);
    input.end();
    await serving;

    assert.equal(lines.length, 2);
    assert.equal(server.clientInfo?.name, "codex-cli");
    const toolsResp = JSON.parse(lines[1]!) as { result: { tools: typeof FIELDSTATION_MCP_TOOLS } };
    assert.equal(toolsResp.result.tools.length, FIELDSTATION_MCP_TOOLS.length);
    // Ensure no GitHub publish or cookie-reading tools exist
    assert.equal(toolsResp.result.tools.some((t) => /publish|cookie|secret|judge/i.test(t.name)), false);

    // 2. Navigate + screenshot + report_check
    const navResp = await server.handleRequest({
      id: 3,
      method: "tools/call",
      params: { name: "navigate", arguments: { url: "https://staging.example.com/checkout" } },
    });
    assert.equal((navResp?.result as { isError: boolean }).isError, false);

    const shotResp = await server.handleRequest({
      id: 4,
      method: "tools/call",
      params: { name: "screenshot", arguments: { label: "checkout" } },
    });
    const shotData = JSON.parse(
      ((shotResp?.result as { content: { text: string }[] }).content[0]!).text,
    ) as { sha256: string; withheld: boolean };
    assert.equal(shotData.withheld, false);

    // Rejects fabricated capture hash
    const fakeHashResp = await server.handleRequest({
      id: 5,
      method: "tools/call",
      params: {
        name: "report_check",
        arguments: {
          id: "chk-bad",
          text: "Fake",
          outcome: "passed",
          basis: "seen",
          evidence_hashes: ["0".repeat(64)],
          reason: "Fabricated",
        },
      },
    });
    assert.equal((fakeHashResp?.result as { isError: boolean }).isError, true);

    // Rejects inferred pass
    const inferredPass = await server.handleRequest({
      id: 6,
      method: "tools/call",
      params: {
        name: "report_check",
        arguments: {
          id: "chk-inf",
          text: "Inferred pass",
          outcome: "passed",
          basis: "inferred",
          reason: "Read code only",
        },
      },
    });
    assert.equal((inferredPass?.result as { isError: boolean }).isError, true);

    // Accepts genuine seen pass citing harness capture hash
    const goodCheck = await server.handleRequest({
      id: 7,
      method: "tools/call",
      params: {
        name: "report_check",
        arguments: {
          id: "chk-1",
          text: "Discount clamps at zero",
          source: "ticket",
          outcome: "passed",
          basis: "seen",
          evidence_hashes: [shotData.sha256],
          reason: "Observed $0.00 total on checkout screen",
        },
      },
    });
    assert.equal((goodCheck?.result as { isError: boolean }).isError, false);

    // Seal bundle for fenced run -> passwords_hidden_count = 1
    const fencedBundle = server.sealBundle({
      change: { host: "github.com", repo: "acme/shop", pr: 42, head_sha: HEAD_SHA },
      startedAt: "2026-12-18T10:55:00Z",
      endedAt: "2026-12-18T11:00:00Z",
      end: "completed",
      executorKind: "claude-code",
      model: "claude-sonnet-4-6",
      confinement: "agent-settings",
      ownAgent: false,
      initiatedBy: { actor_id: "act-123", github_login_hash: null, is_pr_author: false },
      riskAndScope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
    });
    assert.deepEqual(validateEvidenceBundle(fencedBundle, sha256), []);
    assert.equal(fencedBundle.run.change_verified, true);
    assert.equal(fencedBundle.execution.guarantees.passwords_hidden_count, 1);
    assert.equal(fencedBundle.human_post, null);

    // Seal bundle for unconfined own-agent -> passwords_hidden_count MUST be 0
    const ownBundle = server.sealBundle({
      change: { host: "github.com", repo: "acme/shop", pr: 42, head_sha: HEAD_SHA },
      startedAt: "2026-12-18T10:55:00Z",
      endedAt: "2026-12-18T11:00:00Z",
      end: "completed",
      executorKind: "own-agent",
      model: null,
      confinement: "none",
      ownAgent: true,
      initiatedBy: { actor_id: "act-123", github_login_hash: null, is_pr_author: false },
      riskAndScope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
    });
    assert.deepEqual(validateEvidenceBundle(ownBundle, sha256), []);
    assert.equal(ownBundle.execution.guarantees.passwords_hidden_count, 0);
    assert.equal(ownBundle.execution.guarantees.own_agent, true);

    await harness.close();
  });
});

describe("pluggable agent executor registry & Claude Code --restricted fence", () => {
  test("ClaudeCodeAdapter builds restricted fence scrubbing GITHUB_TOKEN and cleans up MCP config", async () => {
    const adapter = new ClaudeCodeAdapter();
    let seenConfigText = "";
    const { invocation, outcome } = await runExecutorAdapter(
      adapter,
      {
        runId: "run-claude-1",
        prompt: "Verify checkout",
        mcpServerCommand: "node",
        mcpServerArgs: ["fst", "mcp"],
        configDir: join(dir, "claude-cfg"),
        workDir: dir,
        restricted: true,
        model: "claude-sonnet-4-6",
        env: {
          PATH: "/usr/bin",
          ANTHROPIC_API_KEY: "ant-key",
          GITHUB_TOKEN: "ghp_must_not_leak_to_fenced_agent",
        },
      },
      async (inv) => {
        seenConfigText = readFileSync(inv.mcpConfigPath, "utf8");
        return {
          exitCode: 0,
          stdout: JSON.stringify({ model: "claude-sonnet-4-6", result: "Verified" }),
          stderr: "",
          timedOut: false,
        };
      },
    );

    assert.equal(invocation.executorKind, CLAUDE_CODE_ADAPTER_ID);
    assert.equal(invocation.confinement, "agent-settings");
    assert.equal(invocation.fenced, true);
    assert.equal(invocation.ownAgent, false);
    assert.ok(invocation.args.includes("--strict-mcp-config"));
    assert.ok(invocation.args.includes("--restricted"));
    assert.ok(invocation.args.includes("--tools"));
    assert.equal(invocation.env.GITHUB_TOKEN, undefined);
    assert.equal(invocation.env.ANTHROPIC_API_KEY, "ant-key");
    assert.match(seenConfigText, /"fieldstation"/);
    assert.equal(existsSync(invocation.mcpConfigPath), false, "ephemeral MCP config must be cleaned up");
    assert.equal(outcome.end, "completed");
    assert.equal(outcome.model, "claude-sonnet-4-6");
  });

  test("OwnAgentAdapter and ExecutorRegistry stay agent-agnostic and accept custom adapters", async () => {
    const registry = createDefaultExecutorRegistry();
    assert.equal(registry.has(CLAUDE_CODE_ADAPTER_ID), true);
    assert.equal(registry.has(OWN_AGENT_ADAPTER_ID), true);

    const own = registry.get(OWN_AGENT_ADAPTER_ID) as OwnAgentAdapter;
    const { invocation, outcome } = await runExecutorAdapter(
      own,
      {
        runId: "run-own-1",
        prompt: "Verify checkout",
        mcpServerCommand: "node",
        mcpServerArgs: ["fst", "mcp"],
        configDir: join(dir, "own-cfg"),
        workDir: dir,
        restricted: true,
        customCommand: "codex",
        customArgs: ["exec"],
      },
      async () => ({ exitCode: 0, stdout: "Done", stderr: "", timedOut: false }),
    );
    assert.equal(invocation.command, "codex");
    assert.equal(invocation.confinement, "none");
    assert.equal(invocation.fenced, false);
    assert.equal(invocation.ownAgent, true);
    assert.equal(outcome.end, "completed");

    // Adding a future adapter (e.g. gemini-cli) requires zero core/harness changes
    const geminiAdapter: AgentExecutorAdapter = {
      id: "gemini-cli",
      displayName: "Gemini CLI",
      supportsHostFencing: false,
      buildInvocation: (spec) => ({
        executorKind: "gemini-cli",
        command: "gemini",
        args: ["-p", spec.prompt],
        env: {},
        confinement: "none",
        fenced: false,
        ownAgent: true,
        mcpConfigPath: join(spec.configDir, `${spec.runId}.json`),
        cleanupPaths: [],
      }),
      parseOutcome: (raw) => ({
        end: raw.exitCode === 0 ? "completed" : "failed",
        model: "gemini-2.5-pro",
        summary: raw.stdout,
        exitCode: raw.exitCode,
      }),
    };
    registry.register(geminiAdapter);
    assert.equal(registry.get("gemini-cli")?.displayName, "Gemini CLI");
  });
});
