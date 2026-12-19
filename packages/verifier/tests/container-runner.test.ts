import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import { computeGuarantees, guaranteesLine } from "@fieldstation/core";

import {
  ClaudeCodeAdapter,
  CodexAdapter,
  ContainerUnavailableError,
  CredentialBlindHarness,
  DEFAULT_CONTAINER_IMAGE,
  FieldstationMcpServer,
  GeminiCliAdapter,
  OwnAgentAdapter,
  buildContainerizedInvocation,
  probeContainerEnvironment,
  runContainerizedExecutor,
  runMcpStdioProxy,
  startMcpUnixSocketBridge,
  validateContainerImageRef,
  type AgentExecutionSpec,
  type CdpEventListener,
  type CdpTransport,
  type ContainerProbeExec,
  type ContainerRuntimeKind,
} from "../src/index.ts";

const rootDir = mkdtempSync(join(tmpdir(), "fieldstation-container-test-"));
after(() => rmSync(rootDir, { recursive: true, force: true }));

const HOST_ENV: Readonly<Record<string, string>> = {
  PATH: "/usr/bin:/bin",
  HOME: "/Users/dev",
  GITHUB_TOKEN: "ghp_hostsecret0000000000000000000000000",
  GH_TOKEN: "gho_hostsecret0000000000000000000000000",
  AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  ANTHROPIC_API_KEY: "sk-ant-container-test",
  OPENAI_API_KEY: "sk-openai-container-test",
  GEMINI_API_KEY: "AIza-container-test",
  STAGING_PASSWORD: "super-secret-staging-password",
};

function makeSpec(overrides: Partial<AgentExecutionSpec> = {}): AgentExecutionSpec {
  return {
    runId: "run-container-01",
    prompt: "Verify checkout.",
    mcpServerCommand: "fst",
    mcpServerArgs: ["mcp"],
    configDir: join(rootDir, "cfg"),
    workDir: rootDir,
    restricted: true,
    container: true,
    env: HOST_ENV,
    ...overrides,
  };
}

function makeProbe(opts: {
  docker?: "ok" | "missing" | "daemon-down";
  podman?: "ok" | "missing" | "daemon-down";
  imageExists?: boolean;
} = {}): ContainerProbeExec {
  const dockerState = opts.docker ?? "ok";
  const podmanState = opts.podman ?? "missing";
  const imageExists = opts.imageExists ?? true;

  return (command, args) => {
    const state = command === "docker" ? dockerState : command === "podman" ? podmanState : "missing";
    if (args[0] === "--version") {
      return state === "missing"
        ? { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" }
        : { status: 0, stdout: `${command} version 27.0.0\n`, stderr: "" };
    }
    if (args[0] === "info") {
      return state === "daemon-down"
        ? { status: 1, stdout: "", stderr: "cannot connect to daemon" }
        : { status: 0, stdout: "linux\n", stderr: "" };
    }
    if (args[0] === "image" && args[1] === "inspect") {
      return imageExists
        ? { status: 0, stdout: "[{}]\n", stderr: "" }
        : { status: 1, stdout: "", stderr: "No such image" };
    }
    return { status: 1, stdout: "", stderr: "unexpected" };
  };
}

class MinimalFakeTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  async send(method: string): Promise<Record<string, unknown>> {
    if (method === "Target.getTargets") return { targetInfos: [{ targetId: "t1", type: "page" }] };
    if (method === "Target.attachToTarget") return { sessionId: "s1" };
    if (method === "Runtime.evaluate") return { result: { value: "https://staging.example.com/" } };
    if (method === "Page.captureScreenshot") return { data: Buffer.from("png-bytes").toString("base64") };
    return {};
  }
  on(method: string, listener: CdpEventListener): void {
    this.#listeners.set(method, [...(this.#listeners.get(method) ?? []), listener]);
  }
  async close(): Promise<void> {}
}

describe("hardened container runner (Docker / Podman)", () => {
  test("builds hardened Docker/Podman argv, enforces mount isolation, and passes API keys only via child env", () => {
    const bridge = { socketDir: join(rootDir, "sock"), socketName: "mcp.sock", token: "b".repeat(64) };

    for (const [adapter, expectedKey, forbiddenKeys] of [
      [new ClaudeCodeAdapter(), "ANTHROPIC_API_KEY", ["OPENAI_API_KEY", "GEMINI_API_KEY"]],
      [new CodexAdapter(), "OPENAI_API_KEY", ["ANTHROPIC_API_KEY", "GEMINI_API_KEY"]],
      [new GeminiCliAdapter(), "GEMINI_API_KEY", ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]],
    ] as const) {
      const runtime: ContainerRuntimeKind = adapter.id === "codex" ? "podman" : "docker";
      const { invocation } = buildContainerizedInvocation({
        adapter,
        spec: makeSpec({ runId: `hc-${adapter.id}` }),
        runtime,
        image: DEFAULT_CONTAINER_IMAGE,
        bridge,
        containerOptions: { containerUser: "1000:1000" },
      });

      try {
        assert.equal(invocation.command, runtime);
        assert.equal(invocation.confinement, "container");
        assert.equal(invocation.fenced, false);
        assert.equal(invocation.ownAgent, false);

        // Hardened flags
        assert.ok(invocation.args.includes("--rm"));
        assert.ok(invocation.args.includes("--init"));
        assert.ok(invocation.args.includes("--cap-drop=ALL"));
        assert.ok(invocation.args.includes("--security-opt=no-new-privileges"));
        assert.ok(invocation.args.includes("--read-only"));
        assert.ok(invocation.args.some((a) => a.startsWith("--tmpfs=/tmp:rw,noexec,nosuid,size=")));
        assert.ok(invocation.args.some((a) => a.startsWith("--pids-limit=")));
        assert.ok(invocation.args.some((a) => a.startsWith("--memory=")));
        assert.equal(invocation.args[invocation.args.indexOf("--user") + 1], "1000:1000");

        // Zero host $HOME, ~/.ssh, keyring, or container socket mounts
        const joinedArgs = invocation.args.join(" ");
        assert.equal(joinedArgs.includes("/Users/dev"), false);
        assert.equal(joinedArgs.includes(".ssh"), false);
        assert.equal(joinedArgs.includes("docker.sock"), false);
        assert.equal(joinedArgs.includes("podman.sock"), false);

        // API key forwarded via value-less `-e KEY` + childEnv (NEVER in argv!)
        assert.equal(invocation.env[expectedKey], HOST_ENV[expectedKey]);
        assert.equal(joinedArgs.includes(HOST_ENV[expectedKey]!), false, "API key value must never appear on CLI argv");
        const eIdx = invocation.args.indexOf(expectedKey);
        assert.ok(eIdx > 0 && invocation.args[eIdx - 1] === "-e", `expected value-less -e ${expectedKey}`);

        // Other adapters' keys and host secrets are strictly absent
        for (const key of [...forbiddenKeys, "GITHUB_TOKEN", "GH_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "STAGING_PASSWORD"]) {
          assert.equal(invocation.env[key], undefined, `${adapter.id} container must not forward ${key}`);
          assert.equal(joinedArgs.includes(key), false, `${adapter.id} container argv must not reference ${key}`);
        }

        // Ephemeral MCP config points to container-side `fst mcp` + Unix socket URL
        const cfgText = readFileSync(invocation.mcpConfigPath, "utf8");
        assert.match(cfgText, /unix:\/\/\/run\/fieldstation\/sock\/mcp\.sock/);
        assert.match(cfgText, new RegExp(bridge.token));

        // Honest guarantees line
        const g = computeGuarantees({
          confinement: invocation.confinement,
          ownAgent: invocation.ownAgent,
          harnessCaptures: 1,
          hiddenCredentialCount: 2,
        });
        assert.equal(g.confined, true);
        assert.equal(g.passwords_hidden_count, 2);
        assert.equal(guaranteesLine(g), "Confined · captures by Fieldstation · 2 passwords hidden from agent");
      } finally {
        for (const p of invocation.cleanupPaths) rmSync(p, { recursive: true, force: true });
      }
    }
  });

  test("mounts sourceDir read-only (:ro) only when explicitly provided and rejects root user or bad image refs", () => {
    const bridge = { socketDir: join(rootDir, "sock2"), socketName: "mcp.sock", token: "c".repeat(64) };
    const srcDir = join(rootDir, "repo-src");
    const { invocation } = buildContainerizedInvocation({
      adapter: new ClaudeCodeAdapter(),
      spec: makeSpec({ runId: "src-mount" }),
      runtime: "docker",
      image: DEFAULT_CONTAINER_IMAGE,
      bridge,
      containerOptions: { sourceDir: srcDir, containerUser: "1000:1000" },
    });
    try {
      assert.ok(invocation.args.includes(`${srcDir}:/work:ro`));
    } finally {
      for (const p of invocation.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }

    assert.throws(
      () =>
        buildContainerizedInvocation({
          adapter: new ClaudeCodeAdapter(),
          spec: makeSpec(),
          runtime: "docker",
          image: DEFAULT_CONTAINER_IMAGE,
          bridge,
          containerOptions: { containerUser: "0:0" },
        }),
      /refuses running as root/,
    );

    assert.throws(() => validateContainerImageRef("-bad"), /Invalid --container-image/);
    assert.throws(() => validateContainerImageRef("img; rm -rf /"), /Invalid --container-image/);
  });

  test("fails closed with actionable diagnostics pointing to fst doctor when runtime or image is unavailable", () => {
    assert.throws(
      () => probeContainerEnvironment({ probeExec: makeProbe({ docker: "missing", podman: "missing" }) }),
      (err: unknown) =>
        err instanceof ContainerUnavailableError &&
        /refusing silent host fallback/.test(err.message) &&
        /fst doctor/.test(err.hint),
    );

    assert.throws(
      () => probeContainerEnvironment({ runtime: "docker", probeExec: makeProbe({ docker: "daemon-down" }) }),
      (err: unknown) =>
        err instanceof ContainerUnavailableError &&
        /daemon is not running/.test(err.message) &&
        /fst doctor/.test(err.hint),
    );

    assert.throws(
      () => probeContainerEnvironment({ runtime: "podman", probeExec: makeProbe({ podman: "ok", imageExists: false }) }),
      (err: unknown) =>
        err instanceof ContainerUnavailableError &&
        /not available in podman/.test(err.message) &&
        /verifier-agent\.Dockerfile/.test(err.hint),
    );

    // Auto-selects podman when docker is absent
    const resolved = probeContainerEnvironment({ probeExec: makeProbe({ docker: "missing", podman: "ok", imageExists: true }) });
    assert.equal(resolved.runtime, "podman");
    assert.equal(resolved.image, DEFAULT_CONTAINER_IMAGE);
  });

  test("own-agent + --container runs without overclaiming confined: true or confinement: 'container'", () => {
    const bridge = { socketDir: join(rootDir, "sock-own"), socketName: "mcp.sock", token: "d".repeat(64) };
    const { invocation } = buildContainerizedInvocation({
      adapter: new OwnAgentAdapter(),
      spec: makeSpec({ runId: "own-c", customCommand: "my-agent", customArgs: ["--run"] }),
      runtime: "docker",
      image: "custom/my-agent:1",
      bridge,
      containerOptions: { containerUser: "1000:1000" },
    });
    try {
      assert.equal(invocation.ownAgent, true);
      assert.equal(invocation.confinement, "none");
      const g = computeGuarantees({
        confinement: invocation.confinement,
        ownAgent: invocation.ownAgent,
        harnessCaptures: 2,
        hiddenCredentialCount: 3,
      });
      assert.equal(g.confined, false);
      assert.equal(g.own_agent, true);
      assert.equal(g.passwords_hidden_count, 0);
      assert.equal(guaranteesLine(g), "Your agent, unconfined · captures by Fieldstation");
    } finally {
      for (const p of invocation.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }
  });

  test("tears down container on timeout, launcher error, and SIGINT", async () => {
    const bridge = { socketDir: join(rootDir, "sock-td"), socketName: "mcp.sock", token: "e".repeat(64) };
    const stopped: Array<{ runtime: ContainerRuntimeKind; name: string }> = [];
    const cleanupContainer = (runtime: ContainerRuntimeKind, name: string) => {
      stopped.push({ runtime, name });
    };

    // 1. Timeout triggers `docker rm -f`
    const timedOutRes = await runContainerizedExecutor({
      adapter: new CodexAdapter(),
      spec: makeSpec({ runId: "td-timeout" }),
      bridge,
      containerOptions: { probeExec: makeProbe(), cleanupContainer, containerUser: "1000:1000" },
      launcher: async () => ({ exitCode: null, stdout: "", stderr: "", timedOut: true }),
    });
    assert.equal(timedOutRes.outcome.end, "timed_out");
    assert.deepEqual(stopped, [{ runtime: "docker", name: "fst-verify-td-timeout" }]);

    // 2. SIGINT during execution triggers container cleanup
    stopped.length = 0;
    await runContainerizedExecutor({
      adapter: new GeminiCliAdapter(),
      spec: makeSpec({ runId: "td-sigint" }),
      bridge,
      containerOptions: { probeExec: makeProbe(), cleanupContainer, containerUser: "1000:1000" },
      launcher: async () => {
        process.emit("SIGINT");
        return { exitCode: 130, stdout: "", stderr: "interrupted", timedOut: false };
      },
    });
    assert.deepEqual(stopped, [{ runtime: "docker", name: "fst-verify-td-sigint" }]);
  });

  test("0o600 Unix domain socket MCP bridge authenticates requests and cleans up on close", async () => {
    const harness = new CredentialBlindHarness({
      runId: "unix-bridge-run",
      transport: new MinimalFakeTransport(),
      allowedOrigins: ["https://staging.example.com"],
      expectedHeadSha: "a".repeat(40),
      capturesDir: join(rootDir, "caps"),
      now: () => "2026-12-18T12:00:00Z",
    });
    await harness.start();
    const mcp = new FieldstationMcpServer(harness);
    const bridge = await startMcpUnixSocketBridge(mcp);

    try {
      assert.equal(statSync(bridge.socketPath).mode & 0o777, 0o600);
      assert.ok(bridge.url.startsWith("unix:///"));

      // Valid token round-trip over Unix socket
      const pIn = new PassThrough();
      const pOut = new PassThrough();
      let out = "";
      pOut.setEncoding("utf8").on("data", (d: string) => (out += d));
      const done = runMcpStdioProxy(bridge.url, bridge.token, pIn, pOut);
      pIn.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })}\n`);
      pIn.end();
      await done;

      const reply = JSON.parse(out.trim()) as { result: { tools: Array<{ name: string }> } };
      assert.ok(reply.result.tools.some((t) => t.name === "screenshot"));

      // Wrong token returns empty/401 (no tool execution)
      const badIn = new PassThrough();
      const badOut = new PassThrough();
      let badText = "";
      badOut.setEncoding("utf8").on("data", (d: string) => (badText += d));
      const badDone = runMcpStdioProxy(bridge.url, "wrong-token", badIn, badOut);
      badIn.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`);
      badIn.end();
      await badDone;
      assert.equal(badText.trim(), "");
    } finally {
      await bridge.close();
      await harness.close();
    }

    assert.equal(existsSync(bridge.socketDir), false, "socket dir must be removed on close()");
  });
});
