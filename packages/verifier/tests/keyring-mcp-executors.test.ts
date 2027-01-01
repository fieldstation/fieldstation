import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import { validateEvidenceBundle } from "@fieldstationsh/core";

import {
  CLAUDE_CODE_ADAPTER_ID,
  ClaudeCodeAdapter,
  CommandSecretStore,
  CredentialBlindHarness,
  FIELDSTATION_MCP_TOOLS,
  FieldstationMcpServer,
  KeychainSecretStore,
  LibsecretStore,
  MemorySecretStore,
  OWN_AGENT_ADAPTER_ID,
  OwnAgentAdapter,
  SECRET_HELPER_ENV_VAR,
  SECRET_HELPER_SCHEMA,
  SHOWN_IN_FRAME_EXPR,
  createDefaultExecutorRegistry,
  createSecretStore,
  loadAccessFromKeyring,
  runExecutorAdapter,
  runMcpStdioProxy,
  saveAccessToKeyring,
  startMcpLoopbackBridge,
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

    await assert.rejects(() => store.set('bad"key', "v"), /quote, backslash, or control character/);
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

  test("CommandSecretStore uses stdin JSON protocol (zero argv secrets), redacts stderr errors, and fails closed on invalid paths", async () => {
    const calls: { cmd: string; args: readonly string[]; stdin?: string; timeoutMs?: number }[] = [];
    const backing = new Map<string, string>();
    const runner: CommandRunner = async (cmd, args, opts) => {
      calls.push({
        cmd,
        args,
        ...(opts?.stdin !== undefined ? { stdin: opts.stdin } : {}),
        ...(opts?.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      });
      const req = JSON.parse(opts?.stdin ?? "{}") as {
        schema: string;
        action: string;
        scope: string;
        key: string;
        value?: string;
      };
      assert.equal(req.schema, SECRET_HELPER_SCHEMA);
      assert.equal(req.scope, "acme");
      if (req.action === "set") {
        backing.set(req.key, req.value ?? "");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (req.action === "get") {
        if (!backing.has(req.key)) {
          return { code: 0, stdout: JSON.stringify({ schema: SECRET_HELPER_SCHEMA, found: false }), stderr: "" };
        }
        return {
          code: 0,
          stdout: JSON.stringify({ schema: SECRET_HELPER_SCHEMA, found: true, value: backing.get(req.key) }),
          stderr: "",
        };
      }
      if (req.action === "delete") {
        backing.delete(req.key);
        return { code: 0, stdout: "", stderr: "" };
      }
      return { code: 1, stdout: "", stderr: "unknown action" };
    };

    const store = createSecretStore("acme", {
      platform: "darwin",
      env: { [SECRET_HELPER_ENV_VAR]: "/usr/local/bin/fst-touchid-helper" },
      runner,
    });
    assert.ok(store instanceof CommandSecretStore);
    assert.equal(store.backend, "external helper (fst-touchid-helper)");

    assert.equal(await store.get("slot:staging"), null);
    await saveAccessToKeyring(store, "staging", {
      basicAuth: { username: "qa-user", password: "SuperSecretPassword!42" },
    });
    // Zero secrets or keys may ever appear in process argv
    for (const c of calls) {
      assert.deepEqual(c.args, []);
      assert.equal(c.cmd, "/usr/local/bin/fst-touchid-helper");
    }
    const loaded = await loadAccessFromKeyring(store, "staging");
    assert.deepEqual(loaded, {
      basicAuth: { username: "qa-user", password: "SuperSecretPassword!42" },
    });
    await store.delete("slot:staging");
    assert.equal(await store.get("slot:staging"), null);

    // Plain-text stdout and exit 44 not-found are also supported
    const plainStore = new CommandSecretStore("acme", "/usr/local/bin/op-wrap", {
      platform: "darwin",
      runner: async (_cmd, _args, opts) => {
        const req = JSON.parse(opts?.stdin ?? "{}") as { key: string };
        if (req.key === "missing") return { code: 44, stdout: "", stderr: "not found" };
        return { code: 0, stdout: "plain-secret-value\n", stderr: "" };
      },
    });
    assert.equal(await plainStore.get("missing"), null);
    assert.equal(await plainStore.get("present"), "plain-secret-value");

    // Non-zero stderr echoing nested JSON credentials or raw tokens must be redacted
    const leakyStore = new CommandSecretStore("acme", "/usr/local/bin/leaky-helper", {
      platform: "darwin",
      runner: async () => ({
        code: 1,
        stdout: "",
        stderr:
          'Touch ID denied while storing {"basicAuth":{"username":"qa","password":"LeakedPassword999!"}} token ghp_1234567890abcdefghij1234567890',
      }),
    });
    await assert.rejects(
      () =>
        leakyStore.set(
          "slot:staging",
          JSON.stringify({ basicAuth: { username: "qa", password: "LeakedPassword999!" } }),
        ),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /Touch ID denied while storing/);
        assert.equal(err.message.includes("LeakedPassword999!"), false, "nested password must be redacted");
        assert.equal(err.message.includes("ghp_1234567890abcdefghij1234567890"), false, "token must be redacted");
        assert.equal(err.message.includes("12345678"), false, "token substrings must not leak through character-splitting");
        assert.equal(err.message.includes("[RED[REDACTED]CTED]"), false, "[REDACTED] marker must remain intact");
        assert.match(err.message, /\[REDACTED\]/);
        return true;
      },
    );

    // Malformed envelope fails closed without echoing stdout
    const badEnvelopeStore = new CommandSecretStore("acme", "/usr/local/bin/bad-env", {
      platform: "darwin",
      runner: async () => ({
        code: 0,
        stdout: JSON.stringify({ schema: SECRET_HELPER_SCHEMA, found: true, value: 12345 }),
        stderr: "",
      }),
    });
    await assert.rejects(() => badEnvelopeStore.get("slot:staging"), /malformed fieldstation-secret-helper\/1/);

    // ENOENT gives actionable hint
    const enoentStore = new CommandSecretStore("acme", "/usr/local/bin/missing-helper", {
      platform: "darwin",
      runner: async () => {
        const e = new Error("spawn ENOENT") as NodeJS.ErrnoException;
        e.code = "ENOENT";
        throw e;
      },
    });
    await assert.rejects(() => enoentStore.get("slot:staging"), /could not be executed \(ENOENT\)/);

    // Relative or control-char FIELDSTATION_SECRET_HELPER fails closed (never silently falls back to OS Keychain)
    assert.throws(
      () => createSecretStore("acme", { platform: "darwin", env: { [SECRET_HELPER_ENV_VAR]: "./local-helper" } }),
      /must be an absolute path/,
    );
    assert.throws(
      () => createSecretStore("acme", { platform: "darwin", env: { [SECRET_HELPER_ENV_VAR]: "/bin/helper\n--bad" } }),
      /must be an absolute path/,
    );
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

  test("enforces keyring origin-binding, libsecret -- guard, MCP protocol/bridge hardening, and executor confinement invariants", async () => {
    // 1. Unsupported platform fails closed; LibsecretStore passes "--" before attributes
    const unsupported = createSecretStore("/tmp/scope", { platform: "freebsd" });
    await assert.rejects(() => unsupported.get("slot"), /no OS keyring adapter/i);
    await assert.rejects(() => unsupported.set("slot", "v"), /no OS keyring adapter/i);

    let libsecretArgs: readonly string[] = [];
    const lib = new LibsecretStore("/tmp/scope", "secret-tool", async (_cmd, args) => {
      libsecretArgs = args;
      return { code: 0, stdout: "", stderr: "" };
    });
    await lib.set("slot:a", "val");
    assert.ok(libsecretArgs.includes("--"), "libsecret must separate flags from attributes with --");

    // 2. Origin-bound keyring credentials allow matching origin and refuse other origins
    const mem = new MemorySecretStore();
    await saveAccessToKeyring(mem, "staging-bound", {
      headers: { "X-Key": "secret-123456" },
      allowedOrigins: ["https://staging.example.com"],
    });
    const allowed = await loadAccessFromKeyring(mem, "staging-bound", "https://staging.example.com");
    assert.equal(allowed?.headers?.["X-Key"], "secret-123456");
    await assert.rejects(
      () => loadAccessFromKeyring(mem, "staging-bound", "https://evil.example.com"),
      /bound to .* cannot be used for/,
    );

    // 3. MCP protocol edge cases: silent notifications, non-object JSON -32600, withheld capture refusal, loopback bridge + stdio proxy
    const transport = new SimpleMockTransport();
    const harness = new CredentialBlindHarness({
      runId: "run-mcp-hardening",
      transport,
      allowedOrigins: ["https://staging.example.com"],
      access: { headers: { "X-Secret": "super_secret_token_9999" } },
      expectedHeadSha: HEAD_SHA,
      now: () => "2026-12-18T10:00:00Z",
    });
    await harness.start();
    await harness.navigate("https://staging.example.com/");
    const server = new FieldstationMcpServer(harness);

    // Notifications (no id) produce zero stdout lines
    const notifIn = new PassThrough();
    const notifOut = new PassThrough();
    const notifChunks: string[] = [];
    notifOut.setEncoding("utf8").on("data", (d: string) => notifChunks.push(d));
    const servePromise = server.serveStdio(notifIn, notifOut);
    notifIn.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    notifIn.write("42\n");
    notifIn.end();
    await servePromise;
    const notifLines = notifChunks.join("").trim().split("\n").filter(Boolean);
    assert.equal(notifLines.length, 1, "notification must not emit a response; non-object JSON emits one -32600");
    assert.equal((JSON.parse(notifLines[0]!) as { error: { code: number } }).error.code, -32600);

    // Withheld capture hash cannot be cited as seen evidence
    transport.shownText = "Leaked super_secret_token_9999 on page";
    const withheld = await harness.screenshot("leaked");
    assert.equal(withheld.withheld, true);
    const badCheck = await server.handleRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "report_check",
        arguments: {
          id: "chk-1",
          text: "Secret page check",
          source: "ticket",
          outcome: "passed",
          basis: "seen",
          evidence_hashes: [withheld.sha256],
        },
      },
    });
    assert.equal((badCheck!.result as { isError?: boolean }).isError, true);

    // Invalid ID with @-mention is rejected on report_limit and report_finding
    const badLimit = await server.handleRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "report_limit", arguments: { id: "lim-@alice", summary: "Blocked" } },
    });
    assert.equal((badLimit!.result as { isError?: boolean }).isError, true);

    // Loopback HTTP bridge + stdio proxy end-to-end (plus unauthenticated 401 check)
    const bridge = await startMcpLoopbackBridge(server);
    try {
      const unauth = await fetch(bridge.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(unauth.status, 401);

      const proxyIn = new PassThrough();
      const proxyOut = new PassThrough();
      const proxyChunks: string[] = [];
      proxyOut.setEncoding("utf8").on("data", (d: string) => proxyChunks.push(d));
      const proxyDone = runMcpStdioProxy(bridge.url, bridge.token, proxyIn, proxyOut);
      proxyIn.write(JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }) + "\n");
      proxyIn.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
      proxyIn.end();
      await proxyDone;
      const proxyLines = proxyChunks.join("").trim().split("\n").filter(Boolean);
      assert.equal(proxyLines.length, 1);
      const parsedTools = JSON.parse(proxyLines[0]!) as { id: number; result: { tools: unknown[] } };
      assert.equal(parsedTools.id, 9);
      assert.equal(parsedTools.result.tools.length, FIELDSTATION_MCP_TOOLS.length);
    } finally {
      await bridge.close();
      await harness.close();
    }

    // 4. ClaudeCodeAdapter confinement & cleanup invariants
    const claude = new ClaudeCodeAdapter();
    assert.throws(
      () =>
        claude.buildInvocation({
          runId: "run-bad",
          prompt: "Verify",
          mcpServerCommand: "node",
          mcpServerArgs: ["fst", "mcp"],
          configDir: join(dir, "cfg-bad"),
          workDir: dir,
          restricted: true,
          customCommand: "/usr/bin/fake",
        }),
      /Refusing --restricted with --agent-cmd/,
    );

    const withSource = claude.buildInvocation({
      runId: "run-src",
      prompt: "Verify",
      mcpServerCommand: "node",
      mcpServerArgs: ["fst", "mcp"],
      configDir: join(dir, "cfg-src"),
      workDir: dir,
      restricted: true,
      sourceDir: "/repo/src",
    });
    assert.ok(withSource.args.includes("mcp__fieldstation,Read,Grep,Glob"));
    assert.ok(withSource.args.includes("--add-dir"));
    assert.ok(withSource.cwd !== undefined && withSource.cwd !== dir, "fenced run must use isolated cwd");
    for (const p of withSource.cleanupPaths) rmSync(p, { recursive: true, force: true });

    // Cleanup runs even if launcher throws, and isolated cwd is passed to launcher
    let launcherCwd = "";
    let isolatedCwdPath = "";
    await assert.rejects(
      () =>
        runExecutorAdapter(
          claude,
          {
            runId: "run-throw",
            prompt: "Verify",
            mcpServerCommand: "node",
            mcpServerArgs: ["fst", "mcp"],
            configDir: join(dir, "cfg-throw"),
            workDir: dir,
            restricted: true,
          },
          async (inv, opts) => {
            launcherCwd = opts.cwd;
            isolatedCwdPath = inv.cwd ?? "";
            throw new Error("spawn failed");
          },
        ),
      /spawn failed/,
    );
    assert.equal(launcherCwd, isolatedCwdPath);
    assert.equal(existsSync(isolatedCwdPath), false, "isolated cwd must be cleaned up on launcher error");

    // is_error: true in Claude JSON output marks outcome failed; invalid model slug ignored
    const errOutcome = claude.parseOutcome({
      exitCode: 0,
      stdout: JSON.stringify({ is_error: true, model: "not a valid model\n@bob", result: "Tool failure" }),
      stderr: "",
      timedOut: false,
    });
    assert.equal(errOutcome.end, "failed");
    assert.equal(errOutcome.model, null);

    // OwnAgentAdapter scrubs GITHUB_TOKEN / AWS_SECRET_ACCESS_KEY
    const own = new OwnAgentAdapter();
    const ownInv = own.buildInvocation({
      runId: "run-own-scrub",
      prompt: "Verify",
      mcpServerCommand: "node",
      mcpServerArgs: ["fst", "mcp"],
      configDir: join(dir, "cfg-own-scrub"),
      workDir: dir,
      restricted: false,
      customCommand: "codex",
      env: { PATH: "/usr/bin", GITHUB_TOKEN: "ghp_secret", AWS_SECRET_ACCESS_KEY: "aws_secret" },
    });
    assert.equal(ownInv.env.GITHUB_TOKEN, undefined);
    assert.equal(ownInv.env.AWS_SECRET_ACCESS_KEY, undefined);
    for (const p of ownInv.cleanupPaths) rmSync(p, { recursive: true, force: true });
  });
});
