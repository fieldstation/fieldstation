import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import { guaranteesLine, type VerificationEvidenceBundle } from "@fieldstationsh/core";
import { containsPersonalData, containsSecret } from "@fieldstationsh/github";
import {
  MemorySecretStore,
  runMcpStdioProxy,
  saveAccessToKeyring,
  type CdpEventListener,
  type CdpTransport,
  type ContainerProbeExec,
} from "@fieldstationsh/verifier";

import { runCli } from "../src/main.ts";
import type { VerifyRuntime } from "../src/verify-command.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-verify-ec-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const HEAD_SHA = "b".repeat(40);

class FakeTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  async send(method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (method === "Target.getTargets") return { targetInfos: [{ targetId: "t1", type: "page" }] };
    if (method === "Target.attachToTarget") return { sessionId: "s1" };
    if (method === "Runtime.evaluate") {
      const expr = String(params?.expression ?? "");
      if (expr.includes("querySelectorAll('meta')")) {
        return {
          result: {
            value: {
              url: "https://staging.example.com/checkout",
              contents: [HEAD_SHA],
            },
          },
        };
      }
      return { result: { value: "https://staging.example.com/checkout" } };
    }
    if (method === "Page.captureScreenshot") {
      return { data: Buffer.from("fake-png-container").toString("base64") };
    }
    return {};
  }
  on(method: string, listener: CdpEventListener): void {
    this.#listeners.set(method, [...(this.#listeners.get(method) ?? []), listener]);
  }
  async close(): Promise<void> {}
}

function makeOkContainerProbe(): ContainerProbeExec {
  return (cmd, args) => {
    if (cmd === "docker" && args[0] === "--version") return { status: 0, stdout: "Docker version 27.0.0\n", stderr: "" };
    if (cmd === "docker" && args[0] === "info") return { status: 0, stdout: "linux\n", stderr: "" };
    if (cmd === "docker" && args[0] === "image" && args[1] === "inspect") return { status: 0, stdout: "[{}]\n", stderr: "" };
    return { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
  };
}

describe("fst verify with first-class Codex/Gemini CLI executors (#18) and --container confinement (#19)", () => {
  test("executes --executor codex --restricted, --executor gemini-cli --restricted, and unrestricted runs with honest bundles", async () => {
    const tenantDir = join(dir, "tenant-executors");
    const store = new MemorySecretStore();
    await saveAccessToKeyring(store, "staging-qa", {
      allowedOrigins: ["https://staging.example.com"],
      basicAuth: { username: "qa", password: "top-secret-password" },
    });

    // 1. Codex --restricted
    const codexRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--head-sha",
        HEAD_SHA,
        "--credential-slot",
        "staging-qa",
        "--executor",
        "codex",
        "--restricted",
        "--model",
        "gpt-5.3-codex",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice", OPENAI_API_KEY: "sk-openai-test", GITHUB_TOKEN: "ghp_neverleak0000000000000000000000" },
        verifyRuntime: {
          runId: "verify-codex-01",
          transport: new FakeTransport(),
          secretStore: store,
          now: () => "2026-12-18T12:00:00Z",
          processLauncher: async (inv) => {
            assert.equal(inv.command, "codex");
            assert.equal(inv.confinement, "agent-settings");
            assert.ok(inv.args.includes("--skip-git-repo-check"));
            assert.equal(inv.env.GITHUB_TOKEN, undefined);
            return {
              exitCode: 0,
              stdout: `${JSON.stringify({ type: "thread.started", session: { model: "gpt-5.3-codex" } })}\n`,
              stderr: "",
              timedOut: false,
            };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(codexRes.code, 0, codexRes.stderr);
    const codexBundle = JSON.parse(
      readFileSync(join(tenantDir, "runs", "verify-codex-01", "bundle.json"), "utf8"),
    ) as VerificationEvidenceBundle;
    assert.equal(codexBundle.execution.executor_kind, "codex");
    assert.equal(codexBundle.execution.model, "gpt-5.3-codex");
    assert.equal(codexBundle.execution.confinement, "agent-settings");
    assert.equal(codexBundle.execution.guarantees.fenced, true);
    assert.equal(codexBundle.execution.guarantees.passwords_hidden_count, 1);

    // 2. Gemini CLI --restricted
    const geminiFencedRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--head-sha",
        HEAD_SHA,
        "--credential-slot",
        "staging-qa",
        "--executor",
        "gemini-cli",
        "--restricted",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice", GEMINI_API_KEY: "AIza-test", GITHUB_TOKEN: "ghp_neverleak0000000000000000000000" },
        verifyRuntime: {
          runId: "verify-gemini-fenced",
          transport: new FakeTransport(),
          secretStore: store,
          now: () => "2026-12-18T12:03:00Z",
          processLauncher: async (inv) => {
            assert.equal(inv.command, "gemini");
            assert.equal(inv.confinement, "agent-settings");
            assert.ok(inv.args.includes("--sandbox"));
            return {
              exitCode: 0,
              stdout: JSON.stringify({ response: "Fenced check.", stats: { models: { "gemini-2.5-pro": {} } } }),
              stderr: "",
              timedOut: false,
            };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(geminiFencedRes.code, 0, geminiFencedRes.stderr);
    const geminiFencedBundle = JSON.parse(
      readFileSync(join(tenantDir, "runs", "verify-gemini-fenced", "bundle.json"), "utf8"),
    ) as VerificationEvidenceBundle;
    assert.equal(geminiFencedBundle.execution.executor_kind, "gemini-cli");
    assert.equal(geminiFencedBundle.execution.confinement, "agent-settings");
    assert.equal(geminiFencedBundle.execution.guarantees.passwords_hidden_count, 1);

    // 3. Gemini CLI unrestricted -> confinement: "none", passwords_hidden_count: 0, and secret summary redacted on failure
    const geminiOpenRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--head-sha",
        HEAD_SHA,
        "--credential-slot",
        "staging-qa",
        "--executor",
        "gemini-cli",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice", GEMINI_API_KEY: "AIza-test", GITHUB_TOKEN: "ghp_neverleak0000000000000000000000" },
        verifyRuntime: {
          runId: "verify-gemini-open",
          transport: new FakeTransport(),
          secretStore: store,
          now: () => "2026-12-18T12:05:00Z",
          processLauncher: async (inv) => {
            assert.equal(inv.command, "gemini");
            assert.equal(inv.confinement, "none");
            assert.equal(inv.env.GITHUB_TOKEN, undefined);
            return {
              exitCode: 1,
              stdout: JSON.stringify({ error: "Auth failed with ghp_leakedAgentSecret1234567890abcd and bob@example.com" }),
              stderr: "",
              timedOut: false,
            };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(geminiOpenRes.code, 1);
    assert.equal(containsSecret(geminiOpenRes.stderr), false, "failed executor summary must redact secrets");
    assert.equal(containsPersonalData(geminiOpenRes.stderr), false, "failed executor summary must redact emails");
    const geminiBundle = JSON.parse(
      readFileSync(join(tenantDir, "runs", "verify-gemini-open", "bundle.json"), "utf8"),
    ) as VerificationEvidenceBundle;
    assert.equal(geminiBundle.execution.executor_kind, "gemini-cli");
    assert.equal(geminiBundle.execution.confinement, "none");
    assert.equal(geminiBundle.execution.guarantees.passwords_hidden_count, 0);
  });

  test("fst verify --container seals confinement: 'container', mounts only socket file, cleans up socket/cfg, and renders Confined guarantees", async () => {
    const tenantDir = join(dir, "tenant-container");
    const store = new MemorySecretStore();
    await saveAccessToKeyring(store, "staging-qa", {
      allowedOrigins: ["https://staging.example.com"],
      basicAuth: { username: "qa", password: "staging-hidden-password" },
    });

    let observedSocketPath = "";
    let observedMcpConfigPath = "";

    const res = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--head-sha",
        HEAD_SHA,
        "--credential-slot",
        "staging-qa",
        "--executor",
        "claude-code",
        "--container",
        "--container-runtime",
        "docker",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice", ANTHROPIC_API_KEY: "sk-ant-test", GITHUB_TOKEN: "ghp_neverleak0000000000000000000000" },
        verifyRuntime: {
          runId: "verify-container-01",
          transport: new FakeTransport(),
          secretStore: store,
          containerProbe: makeOkContainerProbe(),
          containerUser: "1000:1000",
          containerBridgeMode: process.platform === "win32" ? "host-loopback" : "unix-socket",
          now: () => "2026-12-18T12:10:00Z",
          processLauncher: async (inv) => {
            assert.equal(inv.command, "docker");
            assert.equal(inv.confinement, "container");
            assert.ok(inv.args.includes("--cap-drop=ALL"));
            assert.ok(inv.args.includes("--read-only"));
            assert.ok(inv.args.includes("--strict-mcp-config"), "--container must enforce adapter MCP fencing even without --restricted");
            observedMcpConfigPath = inv.mcpConfigPath;

            const mcpCfg = JSON.parse(readFileSync(inv.mcpConfigPath, "utf8")) as {
              mcpServers: { fieldstation: { env: { FIELDSTATION_MCP_URL: string; FIELDSTATION_MCP_TOKEN: string } } };
            };
            const token = mcpCfg.mcpServers.fieldstation.env.FIELDSTATION_MCP_TOKEN;
            let proxyUrl: string;
            if (process.platform === "win32") {
              assert.ok(
                mcpCfg.mcpServers.fieldstation.env.FIELDSTATION_MCP_URL.startsWith("http://host.docker.internal:"),
                "Windows container runs must use authenticated host loopback bridge",
              );
              proxyUrl = mcpCfg.mcpServers.fieldstation.env.FIELDSTATION_MCP_URL.replace(
                "http://host.docker.internal:",
                "http://127.0.0.1:",
              );
            } else {
              // Socket FILE mounted at /run/fieldstation/sock/mcp.sock:rw (never parent dir!)
              const sockMount = inv.args.find((a) => a.endsWith(":/run/fieldstation/sock/mcp.sock:rw"));
              assert.ok(sockMount, "container must bind-mount the Unix socket file directly");
              observedSocketPath = sockMount.slice(0, -":/run/fieldstation/sock/mcp.sock:rw".length);
              proxyUrl = `unix://${observedSocketPath}`;
            }

            const pIn = new PassThrough();
            const pOut = new PassThrough();
            let out = "";
            pOut.setEncoding("utf8").on("data", (d: string) => (out += d));
            const done = runMcpStdioProxy(proxyUrl, token, pIn, pOut);
            pIn.write(
              `${JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: { name: "screenshot", arguments: { label: "container-shot" } },
              })}\n`,
            );
            pIn.end();
            await done;
            assert.ok(out.includes("sha256"));

            return {
              exitCode: 0,
              stdout: JSON.stringify({ model: "claude-sonnet-4-6", result: "Container check passed." }),
              stderr: "",
              timedOut: false,
            };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(res.code, 0, res.stderr);
    assert.equal(existsSync(observedSocketPath), false, "host Unix socket must be cleaned up after run");
    assert.equal(existsSync(observedMcpConfigPath), false, "ephemeral MCP config must be cleaned up after run");

    const bundle = JSON.parse(
      readFileSync(join(tenantDir, "runs", "verify-container-01", "bundle.json"), "utf8"),
    ) as VerificationEvidenceBundle;
    assert.equal(bundle.execution.confinement, "container");
    assert.equal(bundle.execution.guarantees.confined, true);
    assert.equal(bundle.execution.guarantees.captures_by_fieldstation, 1);
    assert.equal(bundle.execution.guarantees.passwords_hidden_count, 1);
    assert.equal(
      guaranteesLine(bundle.execution.guarantees),
      "Confined · captures by Fieldstation · 1 password hidden from agent",
    );
  });

  test("fst verify --container refuses --agent-cmd on first-class adapters and fails closed when runtime or image is missing", async () => {
    const tenantDir = join(dir, "tenant-fail-closed");

    // Refuses --container + --agent-cmd on claude-code (even without --restricted!)
    const agentCmdRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--executor",
        "claude-code",
        "--container",
        "--agent-cmd",
        "/bin/sh",
      ],
      {
        cwd: dir,
        verifyRuntime: {
          transport: new FakeTransport(),
          containerProbe: makeOkContainerProbe(),
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(agentCmdRes.code, 1);
    assert.match(agentCmdRes.stderr, /Refusing --container with --agent-cmd/);

    // Missing runtime fails closed with zero host fallback
    let launched = false;
    const res = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--executor",
        "codex",
        "--container",
      ],
      {
        cwd: dir,
        verifyRuntime: {
          runId: "verify-should-not-create",
          transport: new FakeTransport(),
          containerProbe: () => ({ status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" }),
          processLauncher: async () => {
            launched = true;
            return { exitCode: 0, stdout: "", stderr: "", timedOut: false };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(res.code, 1);
    assert.equal(launched, false);
    assert.match(res.stderr, /refusing silent host fallback/);
    assert.match(res.stderr, /fst doctor/);
    assert.equal(existsSync(join(tenantDir, "runs", "verify-should-not-create")), false);
  });

  test("own-agent + --container actually executes inside container without overclaiming confined: true, and validates flags", async () => {
    const badRuntime = await runCli([
      "verify",
      "https://staging.example.com/checkout",
      "--container-runtime",
      "docker",
    ]);
    assert.equal(badRuntime.code, 2);
    assert.match(badRuntime.stderr, /--container-runtime requires --container/);

    const badImage = await runCli([
      "verify",
      "https://staging.example.com/checkout",
      "--container-image",
      "my/img:1",
    ]);
    assert.equal(badImage.code, 2);
    assert.match(badImage.stderr, /--container-image requires --container/);

    const badModel = await runCli([
      "verify",
      "https://staging.example.com/checkout",
      "--model",
      "-c",
    ]);
    assert.equal(badModel.code, 2);
    assert.match(badModel.stderr, /Invalid --model/);

    const tenantDir = join(dir, "tenant-own-container");
    let sawDockerCommand = false;
    const ownRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--executor",
        "own-agent",
        "--agent-cmd",
        "my-custom-agent",
        "--container",
        "--container-image",
        "custom/my-agent:1",
        "--json",
      ],
      {
        cwd: dir,
        verifyRuntime: {
          runId: "verify-own-container",
          transport: new FakeTransport(),
          containerProbe: makeOkContainerProbe(),
          containerUser: "1000:1000",
          containerBridgeMode: "host-loopback",
          now: () => "2026-12-18T12:15:00Z",
          processLauncher: async (inv) => {
            sawDockerCommand = inv.command === "docker" && inv.args.includes("custom/my-agent:1") && inv.args.includes("my-custom-agent");
            return { exitCode: 0, stdout: "done", stderr: "", timedOut: false };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(ownRes.code, 0, ownRes.stderr);
    assert.equal(sawDockerCommand, true, "own-agent + --container must invoke docker with custom image and agent command");

    const bundle = JSON.parse(
      readFileSync(join(tenantDir, "runs", "verify-own-container", "bundle.json"), "utf8"),
    ) as VerificationEvidenceBundle;
    assert.equal(bundle.execution.confinement, "none");
    assert.equal(bundle.execution.guarantees.confined, false);
    assert.equal(bundle.execution.guarantees.own_agent, true);
    assert.equal(bundle.execution.guarantees.passwords_hidden_count, 0);
  });
});
