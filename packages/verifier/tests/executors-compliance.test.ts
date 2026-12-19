import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { computeGuarantees } from "@fieldstation/core";

import {
  CLAUDE_CODE_ADAPTER_ID,
  CODEX_ADAPTER_ID,
  GEMINI_CLI_ADAPTER_ID,
  CodexAdapter,
  GeminiCliAdapter,
  createDefaultExecutorRegistry,
  runExecutorAdapter,
  type AgentExecutionSpec,
} from "../src/index.ts";

const workDir = mkdtempSync(join(tmpdir(), "fieldstation-executors-test-"));
after(() => rmSync(workDir, { recursive: true, force: true }));

const HOST_ENV_WITH_SECRETS: Readonly<Record<string, string>> = {
  PATH: "/usr/bin:/bin",
  HOME: "/Users/example",
  USER: "example",
  GITHUB_TOKEN: "ghp_sensitive000000000000000000000000",
  GH_TOKEN: "gho_sensitive000000000000000000000000",
  GITHUB_PAT: "github_pat_sensitive0000000000000000000",
  AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  AWS_SESSION_TOKEN: "session-secret-token",
  AWS_PROFILE: "prod-admin",
  UNRELATED_SECRET: "should-not-leak-under-restricted",
  ANTHROPIC_API_KEY: "sk-ant-test-key",
  OPENAI_API_KEY: "sk-openai-test-key",
  OPENAI_BASE_URL: "https://api.openai.com/v1",
  GEMINI_API_KEY: "AIza-test-gemini-key",
  GOOGLE_API_KEY: "AIza-test-google-key",
};

function makeSpec(overrides: Partial<AgentExecutionSpec> = {}): AgentExecutionSpec {
  return {
    runId: "run-compliance-1",
    prompt: "Verify checkout flow via MCP.",
    mcpServerCommand: process.execPath,
    mcpServerArgs: ["/opt/fieldstation/main.js", "mcp"],
    mcpServerEnv: {
      FIELDSTATION_MCP_URL: "http://127.0.0.1:41234/mcp",
      FIELDSTATION_MCP_TOKEN: "a".repeat(64),
    },
    configDir: join(workDir, "cfg"),
    workDir,
    restricted: true,
    env: HOST_ENV_WITH_SECRETS,
    ...overrides,
  };
}

describe("first-class executor compliance suite (claude-code, codex, gemini-cli)", () => {
  const registry = createDefaultExecutorRegistry();
  const firstClassIds = [CLAUDE_CODE_ADAPTER_ID, CODEX_ADAPTER_ID, GEMINI_CLI_ADAPTER_ID] as const;

  test("default registry ships claude-code, codex, gemini-cli, and own-agent", () => {
    assert.deepEqual(
      registry.list().map((a) => a.id).sort(),
      ["claude-code", "codex", "gemini-cli", "own-agent"],
    );
  });

  for (const id of firstClassIds) {
    test(`${id}: enforces env scrubbing, --restricted + --agent-cmd refusal, 0o600 config, cleanup, and honest guarantees`, async () => {
      const adapter = registry.get(id)!;
      assert.equal(adapter.supportsHostFencing, true);

      // 1. Refuses --agent-cmd under --restricted
      assert.throws(
        () => adapter.buildInvocation(makeSpec({ restricted: true, customCommand: "/tmp/evil-bin" })),
        /Refusing --restricted with --agent-cmd/,
      );

      // 2. Restricted run: 0o600 config, isolated cwd, secret scrubbing, honest guarantees, cleanup on success
      let observedConfigPath = "";
      let observedCleanupPaths: readonly string[] = [];
      let observedCwd = "";
      const fencedRes = await runExecutorAdapter(
        adapter,
        makeSpec({ runId: `${id}-fenced`, restricted: true, model: "model-v1" }),
        async (inv, opts) => {
          observedConfigPath = inv.mcpConfigPath;
          observedCleanupPaths = inv.cleanupPaths;
          observedCwd = opts.cwd;

          assert.equal(inv.confinement, "agent-settings");
          assert.equal(inv.fenced, true);
          assert.equal(inv.ownAgent, false);
          assert.notEqual(opts.cwd, workDir, "restricted run must use isolated empty cwd");
          assert.equal(existsSync(inv.mcpConfigPath), true);
          assert.equal(statSync(inv.mcpConfigPath).mode & 0o777, 0o600, "MCP config must be 0o600");

          // Sensitive env vars are strictly scrubbed
          for (const secretKey of [
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "GITHUB_PAT",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_PROFILE",
            "UNRELATED_SECRET",
          ]) {
            assert.equal(inv.env[secretKey], undefined, `${id} must scrub ${secretKey} under --restricted`);
          }

          return { exitCode: 0, stdout: "{}", stderr: "", timedOut: false };
        },
      );

      assert.equal(fencedRes.invocation.confinement, "agent-settings");
      assert.equal(existsSync(observedConfigPath), false, "ephemeral config must be removed after run");
      assert.equal(existsSync(observedCwd), false, "isolated cwd must be removed after run");
      for (const p of observedCleanupPaths) {
        assert.equal(existsSync(p), false, `cleanupPath ${p} must be removed`);
      }

      const fencedGuarantees = computeGuarantees({
        confinement: fencedRes.invocation.confinement,
        ownAgent: fencedRes.invocation.ownAgent,
        harnessCaptures: 2,
        hiddenCredentialCount: 1,
      });
      assert.equal(fencedGuarantees.fenced, true);
      assert.equal(fencedGuarantees.confined, false);
      assert.equal(fencedGuarantees.passwords_hidden_count, 1);

      // 3. Cleanup on launcher error AND timeout
      let errorPaths: readonly string[] = [];
      await assert.rejects(
        runExecutorAdapter(
          adapter,
          makeSpec({ runId: `${id}-err`, restricted: true }),
          async (inv) => {
            errorPaths = inv.cleanupPaths;
            throw new Error("spawn failure");
          },
        ),
        /spawn failure/,
      );
      for (const p of errorPaths) {
        assert.equal(existsSync(p), false, `cleanupPath ${p} must be removed on error`);
      }

      let timeoutPaths: readonly string[] = [];
      const timeoutRes = await runExecutorAdapter(
        adapter,
        makeSpec({ runId: `${id}-timeout`, restricted: true }),
        async (inv) => {
          timeoutPaths = inv.cleanupPaths;
          return { exitCode: null, stdout: "", stderr: "", timedOut: true };
        },
      );
      assert.equal(timeoutRes.outcome.end, "timed_out");
      for (const p of timeoutPaths) {
        assert.equal(existsSync(p), false, `cleanupPath ${p} must be removed on timeout`);
      }

      // 4. Unrestricted run: confinement === "none", passwords_hidden_count === 0, still strips GITHUB_TOKEN & AWS_*
      const unrestrictedRes = await runExecutorAdapter(
        adapter,
        makeSpec({ runId: `${id}-open`, restricted: false }),
        async (inv) => {
          assert.equal(inv.confinement, "none");
          assert.equal(inv.fenced, false);
          assert.equal(inv.ownAgent, false);
          assert.equal(inv.env.GITHUB_TOKEN, undefined);
          assert.equal(inv.env.GH_TOKEN, undefined);
          assert.equal(inv.env.AWS_SECRET_ACCESS_KEY, undefined);
          assert.equal(inv.env.AWS_PROFILE, undefined);
          return { exitCode: 0, stdout: "{}", stderr: "", timedOut: false };
        },
      );
      const openGuarantees = computeGuarantees({
        confinement: unrestrictedRes.invocation.confinement,
        ownAgent: unrestrictedRes.invocation.ownAgent,
        harnessCaptures: 2,
        hiddenCredentialCount: 3,
      });
      assert.equal(openGuarantees.confined, false);
      assert.equal(openGuarantees.fenced, false);
      assert.equal(openGuarantees.passwords_hidden_count, 0);
    });
  }
});

describe("CodexAdapter invocation and outcome parsing", () => {
  const adapter = new CodexAdapter();

  test("builds isolated CODEX_HOME config.toml with fieldstation-only MCP server and read-only sandbox", () => {
    const inv = adapter.buildInvocation(makeSpec({ runId: "codex-inv", restricted: true, model: "gpt-5.3-codex" }));
    try {
      assert.equal(inv.command, "codex");
      assert.deepEqual(inv.args.slice(0, 6), ["exec", "--json", "--sandbox", "read-only", "-m", "gpt-5.3-codex"]);
      assert.equal(inv.env.OPENAI_API_KEY, "sk-openai-test-key");
      assert.equal(inv.env.OPENAI_BASE_URL, "https://api.openai.com/v1");
      assert.equal(inv.env.ANTHROPIC_API_KEY, undefined);
      assert.ok(inv.env.CODEX_HOME && inv.mcpConfigPath.startsWith(inv.env.CODEX_HOME));

      const toml = readFileSync(inv.mcpConfigPath, "utf8");
      assert.match(toml, /\[mcp_servers\.fieldstation\]/);
      assert.match(toml, /FIELDSTATION_MCP_URL = "http:\/\/127\.0\.0\.1:41234\/mcp"/);
      assert.equal(toml.includes("github"), false);
    } finally {
      for (const p of inv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }
  });

  test("parses JSONL stream, single JSON, error events, invalid model slugs, plain text, and timeouts", () => {
    const jsonl = [
      JSON.stringify({ type: "thread.started", session: { model: "gpt-5.3-codex" } }),
      JSON.stringify({ type: "item.completed", item: { type: "agent_message", text: "Checkout verified cleanly." } }),
    ].join("\n");
    assert.deepEqual(adapter.parseOutcome({ exitCode: 0, stdout: jsonl, stderr: "", timedOut: false }), {
      end: "completed",
      model: "gpt-5.3-codex",
      summary: "Checkout verified cleanly.",
      exitCode: 0,
    });

    const errJsonl = [
      JSON.stringify({ type: "turn.started", model: "bad model with spaces!" }),
      JSON.stringify({ type: "error", message: "API quota exceeded" }),
    ].join("\n");
    assert.deepEqual(adapter.parseOutcome({ exitCode: 0, stdout: errJsonl, stderr: "", timedOut: false }), {
      end: "failed",
      model: null,
      summary: "API quota exceeded",
      exitCode: 0,
    });

    assert.deepEqual(adapter.parseOutcome({ exitCode: 0, stdout: "Plain text output\n", stderr: "", timedOut: false }), {
      end: "completed",
      model: null,
      summary: "Plain text output",
      exitCode: 0,
    });

    assert.deepEqual(adapter.parseOutcome({ exitCode: null, stdout: "", stderr: "", timedOut: true }), {
      end: "timed_out",
      model: null,
      summary: "Codex run timed out",
      exitCode: null,
    });
  });
});

describe("GeminiCliAdapter invocation and outcome parsing", () => {
  const adapter = new GeminiCliAdapter();

  test("builds isolated .gemini/settings.json with strict MCP allowlist and --sandbox", () => {
    const inv = adapter.buildInvocation(makeSpec({ runId: "gemini-inv", restricted: true, model: "gemini-2.5-pro" }));
    try {
      assert.equal(inv.command, "gemini");
      assert.ok(inv.args.includes("--output-format"));
      assert.ok(inv.args.includes("json"));
      assert.ok(inv.args.includes("--allowed-mcp-server-names"));
      assert.ok(inv.args.includes("fieldstation"));
      assert.ok(inv.args.includes("--sandbox"));
      assert.ok(inv.args.includes("-m"));
      assert.ok(inv.args.includes("gemini-2.5-pro"));
      assert.equal(inv.env.GEMINI_API_KEY, "AIza-test-gemini-key");
      assert.equal(inv.env.GOOGLE_API_KEY, "AIza-test-google-key");
      assert.equal(inv.env.OPENAI_API_KEY, undefined);
      assert.equal(inv.env.GEMINI_CLI_SYSTEM_SETTINGS_PATH, inv.mcpConfigPath);

      const settings = JSON.parse(readFileSync(inv.mcpConfigPath, "utf8")) as {
        mcpServers: Record<string, unknown>;
        mcp: { allowed: string[] };
      };
      assert.deepEqual(Object.keys(settings.mcpServers), ["fieldstation"]);
      assert.deepEqual(settings.mcp.allowed, ["fieldstation"]);
    } finally {
      for (const p of inv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }
  });

  test("parses structured JSON, stats.models, errors, malformed/plain text, and timeouts", () => {
    const okJson = JSON.stringify({
      response: "Verified discount flow via Fieldstation MCP.",
      stats: { models: { "gemini-2.5-pro": { api: { totalRequests: 2 } } } },
    });
    assert.deepEqual(adapter.parseOutcome({ exitCode: 0, stdout: okJson, stderr: "", timedOut: false }), {
      end: "completed",
      model: "gemini-2.5-pro",
      summary: "Verified discount flow via Fieldstation MCP.",
      exitCode: 0,
    });

    const errJson = JSON.stringify({
      model: "unsafe model\nslug",
      error: { message: "Blocked by safety filter" },
    });
    assert.deepEqual(adapter.parseOutcome({ exitCode: 0, stdout: errJson, stderr: "", timedOut: false }), {
      end: "failed",
      model: null,
      summary: "Blocked by safety filter",
      exitCode: 0,
    });

    assert.deepEqual(adapter.parseOutcome({ exitCode: 1, stdout: "Not JSON stderr fallback", stderr: "", timedOut: false }), {
      end: "failed",
      model: null,
      summary: "Not JSON stderr fallback",
      exitCode: 1,
    });

    assert.deepEqual(adapter.parseOutcome({ exitCode: null, stdout: "", stderr: "", timedOut: true }), {
      end: "timed_out",
      model: null,
      summary: "Gemini CLI run timed out",
      exitCode: null,
    });
  });
});
