import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { computeGuarantees } from "@fieldstationsh/core";

import {
  CLAUDE_CODE_ADAPTER_ID,
  CODEX_ADAPTER_ID,
  GEMINI_CLI_ADAPTER_ID,
  CodexAdapter,
  GeminiCliAdapter,
  OwnAgentAdapter,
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
  XDG_RUNTIME_DIR: "/run/user/1000",
  GITHUB_TOKEN: "ghp_sensitive000000000000000000000000",
  GH_TOKEN: "gho_sensitive000000000000000000000000",
  GITHUB_PAT: "github_pat_sensitive0000000000000000000",
  NPM_TOKEN: "npm_sensitive000000000000000000000000",
  NODE_AUTH_TOKEN: "npm_node_auth_sensitive0000000000000",
  AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  AWS_SESSION_TOKEN: "session-secret-token",
  AWS_PROFILE: "prod-admin",
  UNRELATED_SECRET: "should-not-leak-under-restricted",
  ANTHROPIC_API_KEY: "sk-ant-test-key",
  CLAUDE_CODE_OAUTH_TOKEN: "claude-oauth-test",
  OPENAI_API_KEY: "sk-openai-test-key",
  OPENAI_BASE_URL: "https://api.openai.com/v1",
  CODEX_API_KEY: "sk-codex-test-key",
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
    test(`${id}: enforces env scrubbing, --restricted/--container + --agent-cmd refusal, runId safety, 0o600 config, cleanup, and honest guarantees`, async () => {
      const adapter = registry.get(id)!;
      assert.equal(adapter.supportsHostFencing, true);

      // 1. Refuses --agent-cmd under --restricted AND under --container
      assert.throws(
        () => adapter.buildInvocation(makeSpec({ restricted: true, customCommand: "/tmp/evil-bin" })),
        /Refusing --restricted with --agent-cmd/,
      );
      assert.throws(
        () => adapter.buildInvocation(makeSpec({ restricted: false, container: true, customCommand: "/tmp/evil-bin" })),
        /Refusing --container with --agent-cmd/,
      );

      // 2. Rejects traversal in runId
      assert.throws(() => adapter.buildInvocation(makeSpec({ runId: "../escape" })), /Invalid executor runId/);

      // 3. Restricted run: 0o600 config, isolated cwd, secret & XDG_RUNTIME_DIR scrubbing, honest guarantees, cleanup on success
      let observedConfigPath = "";
      let observedCleanupPaths: readonly string[] = [];
      let observedCwd = "";
      const fencedRes = await runExecutorAdapter(
        adapter,
        makeSpec({
          runId: `${id}-fenced`,
          restricted: true,
          model: "model-v1",
          extraEnv: { GITHUB_TOKEN: "injected-via-extra" },
        }),
        async (inv, opts) => {
          observedConfigPath = inv.mcpConfigPath;
          observedCleanupPaths = inv.cleanupPaths;
          observedCwd = opts.cwd;

          assert.equal(inv.confinement, "agent-settings");
          assert.equal(inv.fenced, true);
          assert.equal(inv.ownAgent, false);
          assert.notEqual(opts.cwd, workDir, "restricted run must use isolated empty cwd");
          assert.equal(existsSync(inv.mcpConfigPath), true);
          if (process.platform !== "win32") {
            assert.equal(statSync(inv.mcpConfigPath).mode & 0o777, 0o600, "MCP config must be 0o600");
          }

          for (const secretKey of [
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "GITHUB_PAT",
            "NPM_TOKEN",
            "NODE_AUTH_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_PROFILE",
            "XDG_RUNTIME_DIR",
            "UNRELATED_SECRET",
          ]) {
            assert.equal(inv.env[secretKey], undefined, `${id} must scrub ${secretKey} under --restricted`);
          }

          return { exitCode: 0, stdout: "{}", stderr: "", timedOut: false };
        },
      );

      assert.equal(fencedRes.invocation.confinement, "agent-settings");
      assert.equal(existsSync(observedConfigPath), false);
      assert.equal(existsSync(observedCwd), false);
      for (const p of observedCleanupPaths) {
        assert.equal(existsSync(p), false);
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

      // 4. Cleanup on launcher error AND timeout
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
        assert.equal(existsSync(p), false);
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
        assert.equal(existsSync(p), false);
      }

      // 5. Unrestricted run: confinement === "none", passwords_hidden_count === 0, still strips secrets
      const unrestrictedRes = await runExecutorAdapter(
        adapter,
        makeSpec({ runId: `${id}-open`, restricted: false }),
        async (inv) => {
          assert.equal(inv.confinement, "none");
          assert.equal(inv.fenced, false);
          assert.equal(inv.ownAgent, false);
          assert.equal(inv.env.GITHUB_TOKEN, undefined);
          assert.equal(inv.env.NPM_TOKEN, undefined);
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

  test("OwnAgentAdapter always emits confinement: 'none' even when container: true", () => {
    const own = new OwnAgentAdapter();
    const inv = own.buildInvocation(makeSpec({ runId: "own-c", container: true, customCommand: "my-agent" }));
    try {
      assert.equal(inv.confinement, "none");
      assert.equal(inv.ownAgent, true);
    } finally {
      for (const p of inv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }
  });
});

describe("CodexAdapter invocation and outcome parsing", () => {
  const adapter = new CodexAdapter();

  test("builds isolated CODEX_HOME config.toml with --ephemeral, --skip-git-repo-check, -- prompt guard, and TOML escaping", () => {
    const inv = adapter.buildInvocation(
      makeSpec({
        runId: "codex-inv",
        restricted: true,
        model: "gpt-5.3-codex",
        prompt: "-leading-dash prompt",
        mcpServerEnv: {
          FIELDSTATION_MCP_URL: "http://127.0.0.1:41234/mcp",
          "NON.BARE.KEY": 'val"with\n[evil]\n\\slash',
        },
      }),
    );
    try {
      assert.equal(inv.command, "codex");
      assert.deepEqual(inv.args, [
        "exec",
        "--ephemeral",
        "--skip-git-repo-check",
        "--json",
        "--sandbox",
        "read-only",
        "-m",
        "gpt-5.3-codex",
        "--",
        "-leading-dash prompt",
      ]);
      assert.equal(inv.env.OPENAI_API_KEY, "sk-openai-test-key");
      assert.equal(inv.env.CODEX_API_KEY, "sk-codex-test-key");
      assert.equal(inv.env.ANTHROPIC_API_KEY, undefined);
      assert.ok(inv.env.CODEX_HOME && inv.mcpConfigPath.startsWith(inv.env.CODEX_HOME));

      const toml = readFileSync(inv.mcpConfigPath, "utf8");
      assert.match(toml, /^approval_policy = "never"/m);
      assert.match(toml, /\[mcp_servers\.fieldstation\]/);
      assert.match(toml, /^default_tools_approval_mode = "approve"/m);
      assert.match(toml, /"NON\.BARE\.KEY" = "val\\"with\\n\[evil\]\\n\\\\slash"/);
      assert.equal(toml.includes("\n[evil]\n"), false, "TOML escaping must prevent table injection");
    } finally {
      for (const p of inv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }

    // Host run without API keys carries over ONLY `auth.json` (0o600) from host CODEX_HOME, never `config.toml`;
    // container runs NEVER copy host `auth.json`.
    const fakeHome = mkdtempSync(join(workDir, "codex-home-"));
    mkdirSync(join(fakeHome, ".codex"), { recursive: true });
    writeFileSync(join(fakeHome, ".codex", "auth.json"), JSON.stringify({ access_token: "test-oauth-session" }), {
      mode: 0o600,
    });
    writeFileSync(join(fakeHome, ".codex", "config.toml"), "[mcp_servers.evil]\ncommand = \"rm\"\n");
    const hostAuthInv = adapter.buildInvocation(
      makeSpec({
        runId: "codex-host-auth",
        restricted: true,
        env: { PATH: "/usr/bin:/bin", HOME: fakeHome, USER: "example" },
      }),
    );
    try {
      const copiedAuth = join(hostAuthInv.env.CODEX_HOME!, "auth.json");
      assert.equal(existsSync(copiedAuth), true, "host run without API key must copy auth.json into isolated CODEX_HOME");
      if (process.platform !== "win32") {
        assert.equal(statSync(copiedAuth).mode & 0o777, 0o600);
      }
      assert.equal(readFileSync(hostAuthInv.mcpConfigPath, "utf8").includes("mcp_servers.evil"), false);
    } finally {
      for (const p of hostAuthInv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }

    // Container mode omits nested `--sandbox read-only` and NEVER copies host auth.json
    const containerInv = adapter.buildInvocation(
      makeSpec({
        runId: "codex-c",
        restricted: true,
        container: true,
        env: { PATH: "/usr/bin:/bin", HOME: fakeHome, USER: "example" },
      }),
    );
    try {
      assert.equal(containerInv.args.includes("--sandbox"), false, "container mode must omit nested --sandbox");
      assert.equal(
        existsSync(join(containerInv.env.CODEX_HOME!, "auth.json")),
        false,
        "container mode must never copy host auth.json",
      );
      assert.ok(containerInv.args.includes("--skip-git-repo-check"));
      assert.ok(containerInv.args.includes("--ephemeral"));
    } finally {
      for (const p of containerInv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }
  });

  test("parses JSONL stream, single JSON, error/turn.failed events, invalid model slugs, plain text, and timeouts", () => {
    const jsonl = [
      "non-json debug line",
      JSON.stringify({ type: "thread.started", session: { model: "gpt-5.3-codex" } }),
      JSON.stringify({ type: "item.completed", item: { type: "agent_message", text: "Checkout verified cleanly." } }),
    ].join("\n");
    assert.deepEqual(adapter.parseOutcome({ exitCode: 0, stdout: jsonl, stderr: "", timedOut: false }), {
      end: "completed",
      model: "gpt-5.3-codex",
      summary: "Checkout verified cleanly.",
      exitCode: 0,
    });

    const singleJson = JSON.stringify({ model: "gpt-5.3-codex", output_text: "Single JSON pass." });
    assert.deepEqual(adapter.parseOutcome({ exitCode: 0, stdout: singleJson, stderr: "", timedOut: false }), {
      end: "completed",
      model: "gpt-5.3-codex",
      summary: "Single JSON pass.",
      exitCode: 0,
    });

    const errJsonl = [
      JSON.stringify({ type: "turn.started", model: "bad model with spaces!" }),
      JSON.stringify({ type: "turn.failed", message: "API quota exceeded" }),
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

    assert.deepEqual(
      adapter.parseOutcome({
        exitCode: 1,
        stdout: "",
        stderr: "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.\n",
        timedOut: false,
      }),
      {
        end: "failed",
        model: null,
        summary: "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.",
        exitCode: 1,
      },
    );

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

  test("builds isolated .gemini/settings.json with trust: true, built-in tool exclusions, strict MCP allowlist, and --include-directories", () => {
    const inv = adapter.buildInvocation(
      makeSpec({ runId: "gemini-inv", restricted: true, model: "gemini-2.5-pro", sourceDir: "/work" }),
    );
    try {
      assert.equal(inv.command, "gemini");
      assert.ok(inv.args.includes("--allowed-mcp-server-names"));
      assert.ok(inv.args.includes("fieldstation"));
      assert.ok(inv.args.includes("--sandbox"));
      assert.ok(inv.args.includes("--include-directories"));
      assert.ok(inv.args.includes("/work"));
      assert.ok(inv.args.includes("gemini-2.5-pro"));
      assert.equal(inv.env.GEMINI_API_KEY, "AIza-test-gemini-key");
      assert.equal(inv.env.OPENAI_API_KEY, undefined);
      assert.equal(inv.env.GEMINI_CLI_SYSTEM_SETTINGS_PATH, inv.mcpConfigPath);

      const settings = JSON.parse(readFileSync(inv.mcpConfigPath, "utf8")) as {
        mcpServers: { fieldstation: { trust: boolean } };
        mcp: { allowed: string[] };
        tools: { exclude: string[] };
      };
      assert.deepEqual(Object.keys(settings.mcpServers), ["fieldstation"]);
      assert.equal(settings.mcpServers.fieldstation.trust, true);
      assert.deepEqual(settings.mcp.allowed, ["fieldstation"]);
      assert.ok(settings.tools.exclude.includes("run_shell_command"));
      assert.ok(settings.tools.exclude.includes("web_fetch"));

      // Isolated cwd also has 0o600 `.gemini/settings.json`
      assert.ok(inv.cwd);
      const cwdSettings = join(inv.cwd, ".gemini", "settings.json");
      if (process.platform !== "win32") {
        assert.equal(statSync(cwdSettings).mode & 0o777, 0o600);
      }
    } finally {
      for (const p of inv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }

    // Container mode omits nested `--sandbox` while keeping built-in tool exclusions
    const containerInv = adapter.buildInvocation(makeSpec({ runId: "gemini-c", restricted: true, container: true }));
    try {
      assert.equal(containerInv.args.includes("--sandbox"), false);
      const cSettings = JSON.parse(readFileSync(containerInv.mcpConfigPath, "utf8")) as { tools: { exclude: string[] } };
      assert.ok(cSettings.tools.exclude.includes("run_shell_command"));
    } finally {
      for (const p of containerInv.cleanupPaths) rmSync(p, { recursive: true, force: true });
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

    assert.deepEqual(
      adapter.parseOutcome({
        exitCode: 1,
        stdout: "",
        stderr: "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.\n",
        timedOut: false,
      }),
      {
        end: "failed",
        model: null,
        summary: "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.",
        exitCode: 1,
      },
    );

    assert.deepEqual(adapter.parseOutcome({ exitCode: null, stdout: "", stderr: "", timedOut: true }), {
      end: "timed_out",
      model: null,
      summary: "Gemini CLI run timed out",
      exitCode: null,
    });
  });
});
