import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import { computeGuarantees, guaranteesLine } from "@fieldstationsh/core";

import {
  ClaudeCodeAdapter,
  CodexAdapter,
  ContainerInterruptedError,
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
  type ContainerBridgeInfo,
  type ContainerProbeExec,
  type ContainerRuntimeKind,
} from "../src/index.ts";

const rootDir = mkdtempSync(join(tmpdir(), "fieldstation-container-test-"));
after(() => rmSync(rootDir, { recursive: true, force: true }));

const HOST_ENV: Readonly<Record<string, string>> = {
  PATH: "/usr/bin:/bin",
  HOME: "/Users/dev",
  DOCKER_CONTEXT: "colima",
  DOCKER_CONFIG: "/Users/dev/.docker",
  GITHUB_TOKEN: "ghp_hostsecret0000000000000000000000000",
  GH_TOKEN: "gho_hostsecret0000000000000000000000000",
  AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  ANTHROPIC_API_KEY: "sk-ant-container-test",
  CLAUDE_CODE_OAUTH_TOKEN: "claude-oauth-container",
  OPENAI_API_KEY: "sk-openai-container-test",
  CODEX_API_KEY: "codex-api-container",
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
    restricted: false, // Even when false, buildContainerizedInvocation forces restricted: true on first-class adapters!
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
      // Must be plain `info` (no Docker-only `--format {{.OSType}}` which breaks Podman!)
      assert.deepEqual(args, ["info"]);
      return state === "daemon-down"
        ? { status: 1, stdout: "", stderr: "cannot connect to daemon" }
        : { status: 0, stdout: "ok\n", stderr: "" };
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
  test("builds hardened Docker/Podman argv, mounts socket FILE (not dir), rewrites container paths, forces adapter restriction, and passes API keys only via child env", () => {
    const sockFile = join(rootDir, "sock", "mcp.sock");
    const bridge: ContainerBridgeInfo = {
      kind: "unix-socket",
      socketPath: sockFile,
      socketName: "mcp.sock",
      token: "b".repeat(64),
    };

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
        assert.ok(invocation.args.includes("--tmpfs=/work:ro,size=1m"));
        assert.ok(invocation.args.some((a) => a.startsWith("--pids-limit=")));
        assert.ok(invocation.args.some((a) => a.startsWith("--memory=")));
        assert.equal(invocation.args[invocation.args.indexOf("--user") + 1], "1000:1000");

        // Podman gets --userns=keep-id; Docker does not
        assert.equal(invocation.args.includes("--userns=keep-id"), runtime === "podman");

        // Socket FILE mounted directly (never writable parent directory!)
        assert.ok(invocation.args.includes(`${sockFile}:/run/fieldstation/sock/mcp.sock:rw`));

        // Host docker/podman CLI keeps HOME + DOCKER_CONTEXT/DOCKER_CONFIG, while container gets -e HOME=/tmp
        assert.equal(invocation.env.HOME, "/Users/dev");
        assert.equal(invocation.env.DOCKER_CONTEXT, "colima");
        assert.equal(invocation.env.DOCKER_CONFIG, "/Users/dev/.docker");
        assert.ok(invocation.args.includes("HOME=/tmp"));

        // Adapter-specific container wiring & forced restriction
        if (adapter.id === "claude-code") {
          assert.equal(invocation.args[invocation.args.indexOf("--mcp-config") + 1], "/run/fieldstation/cfg/mcp.json");
          assert.ok(invocation.args.includes("--strict-mcp-config"));
          assert.equal(invocation.args.includes("--restricted"), false);
        } else if (adapter.id === "codex") {
          assert.ok(invocation.args.includes("CODEX_HOME=/run/fieldstation/cfg"));
          assert.ok(invocation.args.includes("--skip-git-repo-check"));
          assert.equal(invocation.args.includes("--sandbox"), false);
        } else if (adapter.id === "gemini-cli") {
          assert.ok(invocation.args.includes("GEMINI_CLI_SYSTEM_SETTINGS_PATH=/run/fieldstation/cfg/.gemini/settings.json"));
          assert.equal(invocation.args.includes("--sandbox"), false);
        }

        // Zero host $HOME, ~/.ssh, keyring, or container socket mounts in container args
        const joinedArgs = invocation.args.join(" ");
        assert.equal(joinedArgs.includes("/Users/dev"), false);
        assert.equal(joinedArgs.includes(".ssh"), false);
        assert.equal(joinedArgs.includes("docker.sock"), false);
        assert.equal(joinedArgs.includes("podman.sock"), false);

        // API key forwarded via value-less `-e KEY` + childEnv (NEVER in argv!)
        assert.equal(invocation.env[expectedKey], HOST_ENV[expectedKey]);
        assert.equal(joinedArgs.includes(HOST_ENV[expectedKey]!), false);
        const eIdx = invocation.args.indexOf(expectedKey);
        assert.ok(eIdx > 0 && invocation.args[eIdx - 1] === "-e");

        // Other adapters' keys and host secrets are strictly absent
        for (const key of [
          ...forbiddenKeys,
          "GITHUB_TOKEN",
          "GH_TOKEN",
          "AWS_ACCESS_KEY_ID",
          "AWS_SECRET_ACCESS_KEY",
          "STAGING_PASSWORD",
        ]) {
          assert.equal(invocation.env[key], undefined);
          assert.equal(joinedArgs.includes(key), false);
        }

        // Ephemeral MCP config points to container-side `fst mcp` + Unix socket URL
        const cfgText = readFileSync(invocation.mcpConfigPath, "utf8");
        assert.match(cfgText, /unix:\/\/\/run\/fieldstation\/sock\/mcp\.sock/);
        assert.match(cfgText, new RegExp(bridge.token));

        const g = computeGuarantees({
          confinement: invocation.confinement,
          ownAgent: invocation.ownAgent,
          harnessCaptures: 1,
          hiddenCredentialCount: 2,
        });
        assert.equal(g.confined, true);
        assert.equal(guaranteesLine(g), "Confined · captures by Fieldstation · 2 passwords hidden from agent");
      } finally {
        for (const p of invocation.cleanupPaths) rmSync(p, { recursive: true, force: true });
      }
    }
  });

  test("supports host-loopback bridge mode for macOS/VM Docker and Podman runtimes", () => {
    const bridge: ContainerBridgeInfo = { kind: "host-loopback", port: 49123, token: "f".repeat(64) };
    const dockerInv = buildContainerizedInvocation({
      adapter: new ClaudeCodeAdapter(),
      spec: makeSpec({ runId: "mac-docker" }),
      runtime: "docker",
      image: DEFAULT_CONTAINER_IMAGE,
      bridge,
      containerOptions: { containerUser: "1000:1000" },
    }).invocation;
    try {
      assert.ok(dockerInv.args.includes("--add-host=host.docker.internal:host-gateway"));
      assert.match(readFileSync(dockerInv.mcpConfigPath, "utf8"), /http:\/\/host\.docker\.internal:49123\/mcp/);
    } finally {
      for (const p of dockerInv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }

    const podmanInv = buildContainerizedInvocation({
      adapter: new CodexAdapter(),
      spec: makeSpec({ runId: "mac-podman" }),
      runtime: "podman",
      image: DEFAULT_CONTAINER_IMAGE,
      bridge,
      containerOptions: { containerUser: "1000:1000" },
    }).invocation;
    try {
      assert.match(readFileSync(podmanInv.mcpConfigPath, "utf8"), /http:\/\/host\.containers\.internal:49123\/mcp/);
    } finally {
      for (const p of podmanInv.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }
  });

  test("rejects root/non-numeric containerUser BEFORE writing ephemeral config, rejects colon mount paths, and mounts sourceDir :ro", () => {
    const bridge: ContainerBridgeInfo = { kind: "host-loopback", port: 49124, token: "c".repeat(64) };
    const cleanCfgDir = join(rootDir, "no-leak-cfg");
    mkdirSync(cleanCfgDir, { recursive: true });

    for (const badUser of ["0:0", "00:1000", "+0:1000", "1000:0", "root:root", "1000:root", "1000"]) {
      assert.throws(
        () =>
          buildContainerizedInvocation({
            adapter: new ClaudeCodeAdapter(),
            spec: makeSpec({ configDir: cleanCfgDir }),
            runtime: "docker",
            image: DEFAULT_CONTAINER_IMAGE,
            bridge,
            containerOptions: { containerUser: badUser },
          }),
        /numeric non-root UID:GID/,
        `expected rejection for ${badUser}`,
      );
    }
    assert.deepEqual(readdirSync(cleanCfgDir), [], "invalid containerUser must never leak ephemeral config dirs");

    assert.throws(
      () =>
        buildContainerizedInvocation({
          adapter: new ClaudeCodeAdapter(),
          spec: makeSpec(),
          runtime: "docker",
          image: DEFAULT_CONTAINER_IMAGE,
          bridge,
          containerOptions: { containerUser: "1000:1000", sourceDir: "/tmp/evil:ro,bind" },
        }),
      /unsafe host mount path/,
    );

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

    assert.throws(() => validateContainerImageRef("-bad"), /Invalid --container-image/);
    assert.throws(() => validateContainerImageRef("img; rm -rf /"), /Invalid --container-image/);
  });

  test("fails closed with actionable diagnostics including --build-arg and fst doctor when runtime or image is unavailable", () => {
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
      () =>
        probeContainerEnvironment({
          runtime: "podman",
          executorId: "codex",
          probeExec: makeProbe({ podman: "ok", imageExists: false }),
        }),
      (err: unknown) =>
        err instanceof ContainerUnavailableError &&
        /not available in podman/.test(err.message) &&
        /--build-arg INSTALL_CODEX=true/.test(err.hint),
    );

    const resolved = probeContainerEnvironment({ probeExec: makeProbe({ docker: "missing", podman: "ok", imageExists: true }) });
    assert.equal(resolved.runtime, "podman");
    assert.equal(resolved.image, DEFAULT_CONTAINER_IMAGE);
  });

  test("own-agent + --container runs without overclaiming confined: true and scrubs secrets", () => {
    const bridge: ContainerBridgeInfo = { kind: "host-loopback", port: 49125, token: "d".repeat(64) };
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
      assert.ok(invocation.args.includes("FIELDSTATION_MCP_CONFIG=/run/fieldstation/cfg/mcp.json"));
      assert.equal(invocation.env.GITHUB_TOKEN, undefined);
      assert.equal(invocation.env.AWS_SECRET_ACCESS_KEY, undefined);
      const g = computeGuarantees({
        confinement: invocation.confinement,
        ownAgent: invocation.ownAgent,
        harnessCaptures: 2,
        hiddenCredentialCount: 3,
      });
      assert.equal(g.confined, false);
      assert.equal(g.own_agent, true);
      assert.equal(g.passwords_hidden_count, 0);
    } finally {
      for (const p of invocation.cleanupPaths) rmSync(p, { recursive: true, force: true });
    }
  });

  test("tears down container, cleans ephemeral config, and restores signal listeners on timeout, launcher error, SIGINT, and SIGTERM", async () => {
    const bridge: ContainerBridgeInfo = { kind: "host-loopback", port: 49126, token: "e".repeat(64) };
    const stopped: Array<{ runtime: ContainerRuntimeKind; name: string }> = [];
    const cleanupContainer = (runtime: ContainerRuntimeKind, name: string) => {
      stopped.push({ runtime, name });
    };
    const sigintBefore = process.listenerCount("SIGINT");
    const sigtermBefore = process.listenerCount("SIGTERM");

    // 1. Timeout triggers `docker rm -f` and removes cleanupPaths
    let observedPaths: readonly string[] = [];
    const timedOutRes = await runContainerizedExecutor({
      adapter: new CodexAdapter(),
      spec: makeSpec({ runId: "td-timeout" }),
      bridge,
      containerOptions: { probeExec: makeProbe(), cleanupContainer, containerUser: "1000:1000" },
      launcher: async (inv) => {
        observedPaths = inv.cleanupPaths;
        return { exitCode: null, stdout: "", stderr: "", timedOut: true };
      },
    });
    assert.equal(timedOutRes.outcome.end, "timed_out");
    assert.deepEqual(stopped, [{ runtime: "docker", name: "fst-verify-td-timeout" }]);
    for (const p of observedPaths) assert.equal(existsSync(p), false);

    // 2. Launcher throwing error triggers `docker rm -f` and removes cleanupPaths
    stopped.length = 0;
    observedPaths = [];
    await assert.rejects(
      runContainerizedExecutor({
        adapter: new CodexAdapter(),
        spec: makeSpec({ runId: "td-err" }),
        bridge,
        containerOptions: { probeExec: makeProbe(), cleanupContainer, containerUser: "1000:1000" },
        launcher: async (inv) => {
          observedPaths = inv.cleanupPaths;
          throw new Error("docker spawn crashed");
        },
      }),
      /docker spawn crashed/,
    );
    assert.deepEqual(stopped, [{ runtime: "docker", name: "fst-verify-td-err" }]);
    for (const p of observedPaths) assert.equal(existsSync(p), false);

    // 3. SIGINT & SIGTERM trigger `docker rm -f` and throw ContainerInterruptedError so aborted runs aren't sealed
    for (const sig of ["SIGINT", "SIGTERM"] as const) {
      stopped.length = 0;
      await assert.rejects(
        runContainerizedExecutor({
          adapter: new GeminiCliAdapter(),
          spec: makeSpec({ runId: `td-${sig.toLowerCase()}` }),
          bridge,
          containerOptions: { probeExec: makeProbe(), cleanupContainer, containerUser: "1000:1000" },
          launcher: async () => {
            process.emit(sig);
            return { exitCode: 130, stdout: "", stderr: "interrupted", timedOut: false };
          },
        }),
        (err: unknown) => err instanceof ContainerInterruptedError && err.signal === sig,
      );
      assert.deepEqual(stopped, [{ runtime: "docker", name: `fst-verify-td-${sig.toLowerCase()}` }]);
    }

    assert.equal(process.listenerCount("SIGINT"), sigintBefore, "SIGINT listener count must not leak");
    assert.equal(process.listenerCount("SIGTERM"), sigtermBefore, "SIGTERM listener count must not leak");
  });

  test(
    "0o600 Unix domain socket MCP bridge authenticates requests, handles JSON errors/notifications, rejects bad URLs, and cleans up on close",
    { skip: process.platform === "win32" },
    async () => {
    // Reject relative unix:// and non-loopback http:// URLs
    await assert.rejects(
      runMcpStdioProxy("unix://relative.sock", "tok", new PassThrough(), new PassThrough()),
      /clean absolute socket path/,
    );
    await assert.rejects(
      runMcpStdioProxy("unix:///tmp/../etc/sock", "tok", new PassThrough(), new PassThrough()),
      /clean absolute socket path/,
    );
    await assert.rejects(
      runMcpStdioProxy("http://evil.example.com/mcp", "tok", new PassThrough(), new PassThrough()),
      /must be on loopback/,
    );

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

      // Valid token + malformed JSON (-32700) + notification (204)
      const pIn = new PassThrough();
      const pOut = new PassThrough();
      let out = "";
      pOut.setEncoding("utf8").on("data", (d: string) => (out += d));
      const done = runMcpStdioProxy(bridge.url, bridge.token, pIn, pOut);
      pIn.write("not-json\n");
      pIn.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
      pIn.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" })}\n`);
      pIn.end();
      await done;

      const outLines = out.trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
      assert.equal(outLines.length, 2);
      assert.equal((outLines[0]!.error as { code: number }).code, -32700);
      assert.ok(((outLines[1]!.result as { tools: Array<{ name: string }> }).tools).some((t) => t.name === "screenshot"));

      // Wrong token returns empty/401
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
