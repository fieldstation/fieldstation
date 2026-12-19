import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import { guaranteesLine, type VerificationEvidenceBundle } from "@fieldstation/core";
import {
  MemorySecretStore,
  runMcpStdioProxy,
  saveAccessToKeyring,
  type CdpEventListener,
  type CdpTransport,
  type ContainerProbeExec,
} from "@fieldstation/verifier";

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
      if (expr.includes("meta[name=")) return { result: { value: HEAD_SHA } };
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
  test("executes --executor codex --restricted and --executor gemini-cli --restricted end-to-end and seals honest bundles", async () => {
    const tenantDir = join(dir, "tenant-executors");
    const store = new MemorySecretStore();
    await saveAccessToKeyring(store, "staging-qa", {
      allowedOrigins: ["https://staging.example.com"],
      basicAuth: { username: "qa", password: "top-secret-password" },
    });

    // 1. Codex restricted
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

    // 2. Gemini CLI unrestricted -> confinement: "none" and passwords_hidden_count: 0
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
              exitCode: 0,
              stdout: JSON.stringify({ response: "Checked.", stats: { models: { "gemini-2.5-pro": {} } } }),
              stderr: "",
              timedOut: false,
            };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(geminiOpenRes.code, 0, geminiOpenRes.stderr);
    const geminiBundle = JSON.parse(
      readFileSync(join(tenantDir, "runs", "verify-gemini-open", "bundle.json"), "utf8"),
    ) as VerificationEvidenceBundle;
    assert.equal(geminiBundle.execution.executor_kind, "gemini-cli");
    assert.equal(geminiBundle.execution.model, "gemini-2.5-pro");
    assert.equal(geminiBundle.execution.confinement, "none");
    assert.equal(geminiBundle.execution.guarantees.passwords_hidden_count, 0);
  });

  test("fst verify --container seals confinement: 'container' and renders 'Confined · captures by Fieldstation · 1 password hidden from agent'", async () => {
    const tenantDir = join(dir, "tenant-container");
    const store = new MemorySecretStore();
    await saveAccessToKeyring(store, "staging-qa", {
      allowedOrigins: ["https://staging.example.com"],
      basicAuth: { username: "qa", password: "staging-hidden-password" },
    });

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
          now: () => "2026-12-18T12:10:00Z",
          processLauncher: async (inv) => {
            assert.equal(inv.command, "docker");
            assert.equal(inv.confinement, "container");
            assert.ok(inv.args.includes("--cap-drop=ALL"));
            assert.ok(inv.args.includes("--read-only"));

            // Find mounted host Unix socket dir from `-v <hostSockDir>:/run/fieldstation/sock:rw` and talk to live bridge!
            const sockMount = inv.args.find((a) => a.endsWith(":/run/fieldstation/sock:rw"));
            assert.ok(sockMount, "container must mount the host Unix socket dir");
            const hostSockDir = sockMount.slice(0, -":/run/fieldstation/sock:rw".length);
            const mcpCfg = JSON.parse(readFileSync(inv.mcpConfigPath, "utf8")) as {
              mcpServers: { fieldstation: { env: { FIELDSTATION_MCP_TOKEN: string } } };
            };
            const token = mcpCfg.mcpServers.fieldstation.env.FIELDSTATION_MCP_TOKEN;

            const pIn = new PassThrough();
            const pOut = new PassThrough();
            let out = "";
            pOut.setEncoding("utf8").on("data", (d: string) => (out += d));
            const done = runMcpStdioProxy(`unix://${join(hostSockDir, "mcp.sock")}`, token, pIn, pOut);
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
            assert.ok(out.includes("sha256"), "container MCP proxy must receive screenshot hash from host harness");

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

  test("fst verify --container fails closed when Docker/Podman or image is unavailable (zero silent host fallback)", async () => {
    const tenantDir = join(dir, "tenant-fail-closed");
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
    assert.equal(launched, false, "must never fall back to host execution");
    assert.match(res.stderr, /refusing silent host fallback/);
    assert.match(res.stderr, /fst doctor/);
    assert.equal(existsSync(join(tenantDir, "runs", "verify-should-not-create")), false);
  });

  test("own-agent + --container does not overclaim confined: true, and --container-runtime without --container is rejected", async () => {
    const badFlag = await runCli([
      "verify",
      "https://staging.example.com/checkout",
      "--container-runtime",
      "docker",
    ]);
    assert.equal(badFlag.code, 2);
    assert.match(badFlag.stderr, /--container-runtime requires --container/);

    const tenantDir = join(dir, "tenant-own-container");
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
        "--json",
      ],
      {
        cwd: dir,
        verifyRuntime: {
          runId: "verify-own-container",
          transport: new FakeTransport(),
          containerProbe: makeOkContainerProbe(),
          containerUser: "1000:1000",
          now: () => "2026-12-18T12:15:00Z",
          processLauncher: async () => ({ exitCode: 0, stdout: "done", stderr: "", timedOut: false }),
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(ownRes.code, 0, ownRes.stderr);
    const bundle = JSON.parse(
      readFileSync(join(tenantDir, "runs", "verify-own-container", "bundle.json"), "utf8"),
    ) as VerificationEvidenceBundle;
    assert.equal(bundle.execution.confinement, "none");
    assert.equal(bundle.execution.guarantees.confined, false);
    assert.equal(bundle.execution.guarantees.own_agent, true);
    assert.equal(bundle.execution.guarantees.passwords_hidden_count, 0);
  });
});
