import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
} from "@fieldstationsh/core";
import {
  apiRoot,
  sha256Hex,
  tokenUser,
  type Fetch,
  type GitHubResponse,
  type PublishFetch,
} from "@fieldstationsh/github";
import {
  MemorySecretStore,
  SHOWN_IN_FRAME_EXPR,
  resolveRunNotes,
  runMcpStdioProxy,
  saveAccessToKeyring,
  type CdpEventListener,
  type CdpTransport,
  type RunNotesManifest,
} from "@fieldstationsh/verifier";

import { runCli } from "../src/main.ts";
import { AGENT_VERIFY_SCHEMA, type VerifyRuntime } from "../src/verify-command.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-verify-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const BASE_SHA = "1111111111111111111111111111111111111111";
const MERGE_BASE_SHA = "2222222222222222222222222222222222222222";
const HEAD_SHA = "6030aa0badb9399f4fc1a44abe9cdb04fcf7d3dc";
const TREE_SHA = "6666666666666666666666666666666666666666";
const AUTHOR = { id: 101, login: "alice-dev", type: "User" };
const ROOT = "GET /repos/acme/shop";
const page1 = (p: string) => `${ROOT}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

class FakeTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  pageUrl = "about:blank";
  shownText = "Checkout total $0.00";
  pngBase64 = Buffer.from("verified-checkout-png-bytes").toString("base64");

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
        { requestId: "req-1", type: "Document", response: { url: this.pageUrl, status: 200 } },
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
        return { result: { value: { title: "Checkout", url: this.pageUrl, text: "Total $0.00", interactive: [] } } };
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

function buildPrResponses(prNumber = 9, headSha = HEAD_SHA): Map<string, GitHubResponse> {
  return new Map<string, GitHubResponse>([
    [tokenUser, { status: 200, body: AUTHOR }],
    [
      `${ROOT}/pulls/${prNumber}`,
      {
        status: 200,
        body: {
          number: prNumber,
          state: "open",
          merged: false,
          merge_commit_sha: null,
          merged_at: null,
          merged_by: null,
          created_at: "2026-12-18T09:00:00Z",
          user: AUTHOR,
          head: { sha: headSha },
          base: { sha: BASE_SHA },
          commits: 1,
          changed_files: 1,
          body: "Checkout fix",
        },
      },
    ],
    [page1(`pulls/${prNumber}/reviews`), { status: 200, body: [] }],
    [
      page1(`pulls/${prNumber}/commits`),
      {
        status: 200,
        body: [
          {
            sha: headSha,
            commit: { message: "Fix checkout", committer: { date: "2026-12-18T09:10:00Z" }, tree: { sha: TREE_SHA } },
            parents: [{ sha: MERGE_BASE_SHA }],
          },
        ],
      },
    ],
    [page1(`pulls/${prNumber}/files`), { status: 200, body: [{ filename: "src/checkout/pay.ts", previous_filename: null }] }],
    [`${ROOT}/compare/${BASE_SHA}...${headSha}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
    [page1(`commits/${headSha}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } }],
    [page1(`commits/${headSha}/statuses`), { status: 200, body: [] }],
    [
      `${ROOT}/commits/${headSha}`,
      {
        status: 200,
        body: {
          sha: headSha,
          commit: { committer: { date: "2026-12-18T09:10:00Z" }, tree: { sha: TREE_SHA } },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: "src/checkout/pay.ts" }],
        },
      },
    ],
    [
      `${ROOT}/commits/${MERGE_BASE_SHA}`,
      {
        status: 200,
        body: {
          sha: MERGE_BASE_SHA,
          commit: { committer: { date: "2026-12-17T09:00:00Z" }, tree: { sha: TREE_SHA } },
          parents: [],
          files: [],
        },
      },
    ],
  ]);
}

function visibleLinesOutsideDetails(markdown: string): string[] {
  return markdown.replace(/<details>[\s\S]*?<\/details>/g, "<details>...</details>").trimEnd().split("\n");
}

describe("fst verify CLI: lazy-loaded verifier, 3 tiers, secret refusal, and publish handoff", () => {
  test("refuses raw secrets and embedded credentials on the command line", async () => {
    const embedded = await runCli(["verify", "https://qa:password123@staging.example.com"]);
    assert.equal(embedded.code, 2);
    assert.match(embedded.stderr, /Refusing.*keyring/i);

    const queryTok = await runCli(["verify", "acme/shop#9", "--url", "https://staging.example.com/?token=secret123456"]);
    assert.equal(queryTok.code, 2);
    assert.match(queryTok.stderr, /Refusing raw secret/i);

    const ghTok = await runCli(["verify", "acme/shop#9", "--url", "https://staging.example.com", "--model", "ghp_123456789012345678901234567890123456"]);
    assert.equal(ghTok.code, 2);
    assert.match(ghTok.stderr, /Refusing raw secret/i);
  });

  test("runs credential-blind verify end-to-end across all 3 tiers, ingests to ledger, and hands off to fst publish --run", async () => {
    const workDir = join(dir, "repo");
    const tenantDir = join(dir, "verify-tenant");
    const configPath = join(dir, ".fieldstation.json");
    writeFileSync(
      configPath,
      JSON.stringify({
        version: "v1",
        policies: [
          {
            id: "checkout",
            risk: "high",
            paths: ["src/checkout/**"],
            text: "Checkout flows must be verified in the browser.",
            depth: "deep",
          },
        ],
        profiles: {
          staging: {
            origin: "https://staging.example.com",
            buildMetaTag: "fieldstation-build",
          },
        },
      }),
    );

    const secretStore = new MemorySecretStore();
    await saveAccessToKeyring(secretStore, "staging-qa", {
      basicAuth: { username: "qa", password: "KeyringPassword!" },
      headers: { "X-Staging": "keyring-header-secret" },
    });

    const responses = buildPrResponses();
    let rand = 0;
    const fetchFn: Fetch = async (url) => {
      const req = `GET ${url.slice(apiRoot.length)}`;
      const r = responses.get(req) ?? { status: 404, body: { message: "Not Found" } };
      return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
    };

    const makeVerifyRuntime = (runId: string): VerifyRuntime => ({
      transport: new FakeTransport(),
      secretStore,
      runId,
      now: () => "2026-12-18T10:00:00Z",
      sessionDriver: async ({ mcp }) => {
        const shotResp = await mcp.handleRequest({
          id: 1,
          method: "tools/call",
          params: { name: "screenshot", arguments: { label: "checkout" } },
        });
        const shot = JSON.parse(
          ((shotResp?.result as { content: { text: string }[] }).content[0]!).text,
        ) as { sha256: string };
        await mcp.handleRequest({
          id: 2,
          method: "tools/call",
          params: {
            name: "report_check",
            arguments: {
              id: "chk-1",
              text: "Checkout discount clamps at zero",
              source: "ticket",
              outcome: "passed",
              basis: "seen",
              evidence_hashes: [shot.sha256],
              reason: "Saw $0.00 total in browser (local-only-note-sentinel-9942)",
            },
          },
        });
        return { end: "completed", model: "claude-sonnet-4-6", summary: "Verified checkout", exitCode: 0 };
      },
    });

    // 1. Default human tier + --ingest + --restricted + --credential-slot
    const humanRes = await runCli(
      [
        "verify",
        "acme/shop#9",
        "--profile",
        "staging",
        "--config",
        configPath,
        "--tenant",
        tenantDir,
        "--tenant-id",
        "acme",
        "--head-sha",
        HEAD_SHA,
        "--restricted",
        "--credential-slot",
        "staging-qa",
        "--ingest",
      ],
      {
        cwd: workDir,
        env: { GITHUB_TOKEN: "tok", USER: "alice" },
        resolveToken: () => "tok",
        collectDeps: { now: () => "2026-12-18T10:01:00Z", random: () => (++rand).toString(16).padStart(12, "0"), fetchFn },
        verifyRuntime: makeVerifyRuntime("verify-run-01"),
      },
    );
    assert.equal(humanRes.code, 0, humanRes.stderr);
    assert.match(humanRes.stdout, /# Local verification: acme\/shop#9/);
    assert.match(humanRes.stdout, /\*\*Provenance:\*\* `claimed` · \*\*Sufficiency:\*\* `unknown`/);
    assert.match(humanRes.stdout, /2 passwords hidden from agent/);
    assert.match(humanRes.stdout, /<details>/);
    assert.equal(humanRes.stdout.includes("KeyringPassword!"), false, "secret must never appear in stdout");
    assert.equal(humanRes.stdout.includes("keyring-header-secret"), false, "secret must never appear in stdout");
    assert.ok(visibleLinesOutsideDetails(humanRes.stdout).length <= 24);

    // Check persisted run folder (including local-only redacted notes.json)
    const bundlePath = join(tenantDir, "runs", "verify-run-01", "bundle.json");
    const replayPath = join(tenantDir, "runs", "verify-run-01", "replay.json");
    const notesPath = join(tenantDir, "runs", "verify-run-01", "notes.json");
    assert.equal(existsSync(bundlePath), true);
    assert.equal(existsSync(replayPath), true);
    assert.equal(existsSync(notesPath), true);
    const savedNotesRaw = readFileSync(notesPath, "utf8");
    assert.match(savedNotesRaw, /"schema":\s*"fieldstation-notes\/1"/);
    assert.match(savedNotesRaw, /Checkout discount clamps at zero/);
    assert.equal(savedNotesRaw.includes("KeyringPassword!"), false, "secret must never appear in notes.json");
    const savedBundle = JSON.parse(readFileSync(bundlePath, "utf8")) as VerificationEvidenceBundle;
    assert.equal(savedBundle.schema, EVIDENCE_BUNDLE_SCHEMA);
    assert.deepEqual(validateEvidenceBundle(savedBundle, sha256Hex), []);
    assert.equal(savedBundle.human_post, null);
    assert.equal(readFileSync(bundlePath, "utf8").includes("KeyringPassword!"), false);
    assert.equal(
      readFileSync(bundlePath, "utf8").includes("local-only-note-sentinel-9942"),
      false,
      "local notes.json free text must never appear in bundle.json",
    );

    // 2. Agent JSON tier (`--json`)
    const jsonRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--restricted",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: makeVerifyRuntime("verify-run-02"),
      },
    );
    assert.equal(jsonRes.code, 0, jsonRes.stderr);
    const agentOut = JSON.parse(jsonRes.stdout) as {
      schema: string;
      runId: string;
      grade: { provenance: string; sufficiency: string };
      captures: { sha256: string }[];
    };
    assert.equal(agentOut.schema, AGENT_VERIFY_SCHEMA);
    assert.equal(agentOut.runId, "verify-run-02");
    assert.equal(agentOut.grade.provenance, "claimed");
    assert.equal(agentOut.grade.sufficiency, "unknown");
    assert.equal(agentOut.captures.length, 1);

    // 3. Full auditor tier (`--full`)
    const fullRes = await runCli(
      ["verify", "https://staging.example.com/checkout", "--tenant", tenantDir, "--full"],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: makeVerifyRuntime("verify-run-03"),
      },
    );
    assert.equal(fullRes.code, 0, fullRes.stderr);
    const fullOut = JSON.parse(fullRes.stdout) as {
      bundle: VerificationEvidenceBundle;
      replay: { schema: string; frames: unknown[] };
    };
    assert.equal(fullOut.bundle.schema, EVIDENCE_BUNDLE_SCHEMA);
    assert.equal(fullOut.replay.schema, "fieldstation-replay/1");

    // 4. Two-stage handoff: `fst brief` sees the ingested local bundle, and human-gated `fst publish --run` attaches capture
    //    WITHOUT ever leaking local-only `notes.json` text into ledger or GitHub payloads!
    const briefRes = await runCli(["brief", "acme/shop#9", "--tenant", tenantDir, "--json"]);
    assert.equal(briefRes.code, 0, briefRes.stderr);
    assert.match(briefRes.stdout, /fieldstation\/verify/);
    assert.equal(briefRes.stdout.includes("local-only-note-sentinel-9942"), false);

    const briefFullRes = await runCli(["brief", "acme/shop#9", "--tenant", tenantDir, "--full"]);
    assert.equal(briefFullRes.code, 0, briefFullRes.stderr);
    assert.equal(briefFullRes.stdout.includes("local-only-note-sentinel-9942"), false);

    let ghArgs: readonly string[] = [];
    let publishedCommentBody = "";
    const publishFetch: PublishFetch = async (url, init) => {
      if (init.method === "GET" && url.includes("/comments")) return { status: 200, text: async () => "[]" };
      if (init.method === "POST" && url.endsWith("/comments")) {
        publishedCommentBody = init.body ?? "";
        return { status: 201, text: async () => JSON.stringify({ id: 500, html_url: "https://github.com/acme/shop/pull/9#issuecomment-500" }) };
      }
      if (init.method === "POST" && url.includes("/statuses/")) return { status: 201, text: async () => "{}" };
      return { status: 404, text: async () => "{}" };
    };
    const pubRes = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm", "--run", "verify-run-01"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        publishConfirm: () => true,
        collectDeps: { now: () => "2026-12-18T10:05:00Z", random: () => (++rand).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
        execGh: (args) => {
          ghArgs = args;
          return { status: 0, stdout: "https://github.com/acme/shop/pull/9/artifacts/99\n", stderr: "" };
        },
      },
    );
    assert.equal(pubRes.code, 0, pubRes.stderr);
    assert.ok(ghArgs.some((a) => a.includes("01-checkout-")));
    assert.equal(publishedCommentBody.includes("local-only-note-sentinel-9942"), false);
    assert.equal(ghArgs.some((a) => a.includes("notes.json")), false);
  });

  test("exercises live loopback MCP bridge via processLauncher, --agent-arg --* values, and non-zero exit on failed executor", async () => {
    const tenantDir = join(dir, "live-bridge-tenant");
    const transport = new FakeTransport();

    // 1. Real adapter launch path using processLauncher connected to the live loopback MCP bridge
    let seenAgentArgs: readonly string[] = [];
    const okRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--executor",
        "own-agent",
        "--agent-cmd",
        "codex",
        "--agent-arg",
        "--full-auto",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-bridge-01",
          transport,
          now: () => "2026-12-18T10:00:00Z",
          processLauncher: async (invocation) => {
            seenAgentArgs = invocation.args;
            const cfg = JSON.parse(readFileSync(invocation.mcpConfigPath, "utf8")) as {
              mcpServers: { fieldstation: { env?: Record<string, string> } };
            };
            const mcpEnv = cfg.mcpServers.fieldstation.env ?? {};
            assert.ok(mcpEnv.FIELDSTATION_MCP_URL, "bridge URL must be wired into MCP config");
            assert.ok(mcpEnv.FIELDSTATION_MCP_TOKEN, "bridge token must be wired into MCP config");

            // Speak real MCP JSON-RPC through runMcpStdioProxy against the live loopback bridge!
            const pIn = new PassThrough();
            const pOut = new PassThrough();
            const chunks: string[] = [];
            pOut.setEncoding("utf8").on("data", (d: string) => chunks.push(d));
            const done = runMcpStdioProxy(mcpEnv.FIELDSTATION_MCP_URL, mcpEnv.FIELDSTATION_MCP_TOKEN, pIn, pOut);
            pIn.write(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: { name: "screenshot", arguments: { label: "live-bridge" } },
              }) + "\n",
            );
            pIn.end();
            await done;
            const shotReply = JSON.parse(chunks.join("").trim()) as {
              result: { content: { text: string }[] };
            };
            const shot = JSON.parse(shotReply.result.content[0]!.text) as { sha256: string };

            const pIn2 = new PassThrough();
            const pOut2 = new PassThrough();
            const done2 = runMcpStdioProxy(mcpEnv.FIELDSTATION_MCP_URL, mcpEnv.FIELDSTATION_MCP_TOKEN, pIn2, pOut2);
            pIn2.write(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 2,
                method: "tools/call",
                params: {
                  name: "report_check",
                  arguments: {
                    id: "chk-live",
                    text: "Live bridge check",
                    source: "ticket",
                    outcome: "passed",
                    basis: "seen",
                    evidence_hashes: [shot.sha256],
                  },
                },
              }) + "\n",
            );
            pIn2.end();
            await done2;

            return { exitCode: 0, stdout: "Bridge ok", stderr: "", timedOut: false };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(okRes.code, 0, okRes.stderr);
    assert.ok(seenAgentArgs.includes("--full-auto"), "--agent-arg must accept --* values");
    const parsed = JSON.parse(okRes.stdout) as { runId: string; captures: { sha256: string }[] };
    assert.equal(parsed.runId, "verify-bridge-01");
    assert.equal(parsed.captures.length, 1);

    // 2. Non-zero exit code when executor fails
    const failRes = await runCli(
      [
        "verify",
        "https://staging.example.com/checkout",
        "--tenant",
        tenantDir,
        "--executor",
        "own-agent",
        "--agent-cmd",
        "codex",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-bridge-fail",
          transport: new FakeTransport(),
          now: () => "2026-12-18T10:01:00Z",
          processLauncher: async () => ({ exitCode: 1, stdout: "", stderr: "agent crashed", timedOut: false }),
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(failRes.code, 1);
    assert.equal(existsSync(join(tenantDir, "runs", "verify-bridge-fail", "bundle.json")), true);
  });

  test("fails closed as blocked-or-not-assessed on expired or server-rejected sessions, and supports --interactive-login", async () => {
    const tenantDir = join(dir, "tenant-sso-verify");
    const store = new MemorySecretStore();

    // 1. Expired keyring session fails closed before launching Chrome or any LLM agent
    await saveAccessToKeyring(store, "expired-sso", {
      allowedOrigins: ["https://staging.example.com"],
      cookies: [
        {
          name: "sid",
          value: "expired-secret-cookie-1234",
          url: "https://staging.example.com/",
          expires: Math.floor(Date.parse("2026-12-23T11:00:00Z") / 1000),
        },
      ],
      session: {
        capturedAt: "2026-12-23T10:00:00Z",
        expiresAt: "2026-12-23T11:00:00Z",
        source: "interactive-login",
      },
    });
    let driverCalled = false;
    let transportCreated = false;
    const expiredRes = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--tenant",
        tenantDir,
        "--credential-slot",
        "expired-sso",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-expired-01",
          secretStore: store,
          now: () => "2026-12-23T12:00:00Z",
          createTransport: async () => {
            transportCreated = true;
            return new FakeTransport();
          },
          sessionDriver: async () => {
            driverCalled = true;
            return { end: "completed", model: "claude-sonnet-4-6", summary: "ok", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(expiredRes.code, 1);
    assert.equal(transportCreated, false, "must not launch Chrome when session is already expired");
    assert.equal(driverCalled, false, "must not invoke agent when session is expired");
    assert.match(expiredRes.stderr, /fst creds login expired-sso --origin https:\/\/staging\.example\.com/);
    const expiredOut = JSON.parse(expiredRes.stdout) as {
      grade: { claim: string };
      run: { end: string; change_verified: boolean | null };
      sessionBlocked: boolean;
      sessionHint: string;
      bundlePath: string;
    };
    assert.equal(expiredOut.grade.claim, "blocked-or-not-assessed");
    assert.equal(expiredOut.run.end, "blocked");
    assert.equal(expiredOut.run.change_verified, null);
    assert.equal(expiredOut.sessionBlocked, true);
    assert.match(expiredOut.sessionHint, /fst creds login expired-sso/);
    assert.equal(readFileSync(expiredOut.bundlePath, "utf8").includes("expired-secret-cookie-1234"), false);

    // 2. Server-rejected session (off-origin SSO redirect with PII login_hint) fails closed before invoking agent,
    //    writes verified notes.json hashes (no trailing-slash mismatch), and keeps PII out of replay.json
    await saveAccessToKeyring(store, "live-but-rejected", {
      allowedOrigins: ["https://staging.example.com"],
      cookies: [
        {
          name: "sid",
          value: "revoked-secret-cookie-5678",
          url: "https://staging.example.com/",
          expires: Math.floor(Date.parse("2026-12-23T15:00:00Z") / 1000),
        },
      ],
      session: {
        capturedAt: "2026-12-23T11:00:00Z",
        expiresAt: "2026-12-23T15:00:00Z",
        source: "interactive-login",
      },
    });
    const listeners = new Map<string, ((p: Record<string, unknown>, s?: string) => void)[]>();
    const rejectingTransport: CdpTransport = {
      async send(method, _params = {}, sessionId) {
        if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
        if (method === "Target.createTarget") return { targetId: "t-1" };
        if (method === "Target.attachToTarget") return { sessionId: "s-1" };
        if (method === "Page.navigate") {
          for (const fn of listeners.get("Network.responseReceived") ?? []) {
            fn(
              {
                requestId: "r-sso",
                frameId: "f-1",
                type: "Document",
                response: { url: "https://acme.okta.com/oauth2/authorize?login_hint=alice@acme.com&code=secret99", status: 200 },
              },
              sessionId,
            );
          }
          return { frameId: "f-1" };
        }
        return {};
      },
      on(method, listener) {
        const list = listeners.get(method) ?? [];
        list.push(listener);
        listeners.set(method, list);
      },
      async close() {},
    };
    const rejectedRes = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--tenant",
        tenantDir,
        "--credential-slot",
        "live-but-rejected",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-rejected-sso",
          secretStore: store,
          transport: rejectingTransport,
          now: () => "2026-12-23T12:00:00Z",
          sessionDriver: async () => {
            driverCalled = true;
            return { end: "completed", model: "claude-sonnet-4-6", summary: "ok", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(rejectedRes.code, 1);
    assert.equal(driverCalled, false, "must abort before agent when staging redirects off-origin to IdP");
    const rejectedOut = JSON.parse(rejectedRes.stdout) as {
      grade: { claim: string };
      sessionBlocked: boolean;
      sessionHint: string;
      bundlePath: string;
      replayPath: string;
      runDir: string;
    };
    assert.equal(rejectedOut.grade.claim, "blocked-or-not-assessed");
    assert.equal(rejectedOut.sessionBlocked, true);
    assert.match(rejectedOut.sessionHint, /fst creds login live-but-rejected/);
    const rejectedReplayRaw = readFileSync(rejectedOut.replayPath, "utf8");
    assert.equal(rejectedReplayRaw.includes("alice@acme.com"), false, "IdP email must not leak into replay.json");
    assert.equal(rejectedReplayRaw.includes("secret99"), false, "IdP oauth code must not leak into replay.json");
    const rejectedBundle = JSON.parse(readFileSync(rejectedOut.bundlePath, "utf8")) as VerificationEvidenceBundle;
    const rejectedNotes = JSON.parse(readFileSync(join(rejectedOut.runDir, "notes.json"), "utf8")) as RunNotesManifest;
    assert.equal(
      resolveRunNotes(rejectedBundle, rejectedNotes).limits.get("lim-session-rejected")?.status,
      "verified",
      "blocked limit note hash must verify cleanly in fst triage",
    );

    // 2b. Guard errors: --interactive-login without --credential-slot and invalid slot names fail at parse time
    const noSlotInteractive = await runCli(["verify", "https://staging.example.com/dashboard", "--interactive-login"]);
    assert.equal(noSlotInteractive.code, 2);
    assert.match(noSlotInteractive.stderr, /requires --credential-slot/);
    const badSlotName = await runCli([
      "verify",
      "https://staging.example.com/dashboard",
      "--credential-slot",
      "../escape",
      "--interactive-login",
    ]);
    assert.equal(badSlotName.code, 2);
    assert.match(badSlotName.stderr, /Invalid credential slot/);

    // 3. --interactive-login captures session into keyring, closes visible browser BEFORE launching headless verify
    const lifecycleOrder: string[] = [];
    const loginTransport: CdpTransport = {
      async send(method) {
        if (method === "Target.getTargets") {
          return { targetInfos: [{ targetId: "p-1", type: "page", url: "https://staging.example.com/dashboard" }] };
        }
        if (method === "Target.attachToTarget") return { sessionId: "login-sid" };
        if (method === "Network.getCookies") {
          return {
            cookies: [
              {
                name: "sso_sid",
                value: "captured-interactive-secret-1234",
                domain: "staging.example.com",
                path: "/",
                httpOnly: true,
                secure: true,
                expires: Math.floor(Date.parse("2026-12-23T16:00:00Z") / 1000),
              },
            ],
          };
        }
        if (method === "Runtime.evaluate") {
          return {
            result: {
              value: {
                origin: "https://staging.example.com",
                href: "https://staging.example.com/dashboard",
                localStorage: {},
                sessionStorage: {},
              },
            },
          };
        }
        return {};
      },
      on() {},
      async close() {
        lifecycleOrder.push("visible-closed");
      },
    };
    const interactiveRes = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--tenant",
        tenantDir,
        "--credential-slot",
        "fresh-sso",
        "--interactive-login",
        "--restricted",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-interactive-01",
          secretStore: store,
          loginTransport,
          waitForUserReady: async () => {},
          createTransport: async () => {
            lifecycleOrder.push("headless-launched");
            return new FakeTransport();
          },
          now: () => "2026-12-23T12:00:00Z",
          sessionDriver: async ({ mcp }) => {
            const shotResp = await mcp.handleRequest({
              id: 1,
              method: "tools/call",
              params: { name: "screenshot", arguments: { label: "authed" } },
            });
            const parsedShot = JSON.parse(
              ((shotResp?.result as { content: { text: string }[] }).content[0]!).text,
            ) as { sha256: string };
            await mcp.handleRequest({
              id: 2,
              method: "tools/call",
              params: {
                name: "report_check",
                arguments: {
                  id: "chk-sso",
                  text: "Dashboard renders behind SSO",
                  source: "ticket",
                  outcome: "passed",
                  basis: "seen",
                  evidence_hashes: [parsedShot.sha256],
                },
              },
            });
            return { end: "completed", model: "claude-sonnet-4-6", summary: "verified", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(interactiveRes.code, 0, interactiveRes.stderr);
    assert.deepEqual(lifecycleOrder, ["visible-closed", "headless-launched"]);
    const interactiveOut = JSON.parse(interactiveRes.stdout) as {
      guarantees: { passwords_hidden_count: number };
      bundlePath: string;
    };
    assert.equal(interactiveOut.guarantees.passwords_hidden_count, 1);
    assert.equal(readFileSync(interactiveOut.bundlePath, "utf8").includes("captured-interactive-secret-1234"), false);

    // 4. --refresh-on-expiry guards + preflight expired slot refresh + runtime same-origin sign-in wall retry (#41)
    const noSlotRefresh = await runCli(["verify", "https://staging.example.com/dashboard", "--refresh-on-expiry"]);
    assert.equal(noSlotRefresh.code, 2);
    assert.match(noSlotRefresh.stderr, /--refresh-on-expiry requires --credential-slot/);

    const bothFlags = await runCli([
      "verify",
      "https://staging.example.com/dashboard",
      "--credential-slot",
      "expired-sso",
      "--interactive-login",
      "--refresh-on-expiry",
    ]);
    assert.equal(bothFlags.code, 2);
    assert.match(bothFlags.stderr, /Cannot combine --interactive-login with --refresh-on-expiry/);

    const nonTtyVerifyRefresh = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--tenant",
        tenantDir,
        "--credential-slot",
        "expired-sso",
        "--refresh-on-expiry",
      ],
      { cwd: dir, verifyRuntime: { secretStore: store, stdin: new PassThrough() } satisfies VerifyRuntime },
    );
    assert.equal(nonTtyVerifyRefresh.code, 2);
    assert.match(nonTtyVerifyRefresh.stderr, /requires an interactive TTY/);

    // 4a. Preflight expired slot refresh -> visible login closes before headless verify launches
    const refreshOrder: string[] = [];
    const makeVerifyLoginTransport = (order: string[], cookieVal: string): CdpTransport => ({
      async send(method) {
        if (method === "Target.getTargets") {
          return { targetInfos: [{ targetId: "p-1", type: "page", url: "https://staging.example.com/dashboard" }] };
        }
        if (method === "Target.attachToTarget") return { sessionId: "login-sid" };
        if (method === "Network.getCookies") {
          return {
            cookies: [
              {
                name: "sso_sid",
                value: cookieVal,
                domain: "staging.example.com",
                path: "/",
                httpOnly: true,
                secure: true,
                expires: Math.floor(Date.parse("2026-12-23T18:00:00Z") / 1000),
              },
            ],
          };
        }
        if (method === "Runtime.evaluate") {
          return {
            result: {
              value: {
                origin: "https://staging.example.com",
                href: "https://staging.example.com/dashboard",
                localStorage: {},
                sessionStorage: {},
              },
            },
          };
        }
        return {};
      },
      on() {},
      async close() {
        order.push("visible-closed");
      },
    });

    const preflightRefreshVerify = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--tenant",
        tenantDir,
        "--credential-slot",
        "expired-sso",
        "--refresh-on-expiry",
        "--restricted",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-refresh-preflight",
          secretStore: store,
          loginTransport: makeVerifyLoginTransport(refreshOrder, "refreshed-verify-cookie-111"),
          waitForUserReady: async () => {},
          onPrompt: () => {},
          createTransport: async () => {
            refreshOrder.push("headless-launched");
            return new FakeTransport();
          },
          now: () => "2026-12-23T12:00:00Z",
          sessionDriver: async ({ mcp }) => {
            const shot = await mcp.handleRequest({ id: 1, method: "tools/call", params: { name: "screenshot", arguments: { label: "ok" } } });
            const parsedShot = JSON.parse(((shot?.result as { content: { text: string }[] }).content[0]!).text) as { sha256: string };
            await mcp.handleRequest({
              id: 2,
              method: "tools/call",
              params: {
                name: "report_check",
                arguments: { id: "chk-refreshed", text: "Authed after refresh", source: "ticket", outcome: "passed", basis: "seen", evidence_hashes: [parsedShot.sha256], reason: "ok" },
              },
            });
            return { end: "completed", model: "claude-sonnet-4-6", summary: "ok", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(preflightRefreshVerify.code, 0, preflightRefreshVerify.stderr);
    assert.deepEqual(refreshOrder, ["visible-closed", "headless-launched"]);
    const preflightVerifyOut = JSON.parse(preflightRefreshVerify.stdout) as { sessionRefreshed: boolean; bundlePath: string };
    assert.equal(preflightVerifyOut.sessionRefreshed, true);
    assert.equal(readFileSync(preflightVerifyOut.bundlePath, "utf8").includes("refreshed-verify-cookie-111"), false);

    // 4b. Runtime same-origin sign-in wall redirect -> refreshes once, retries cleanly, and succeeds
    const runtimeRefreshOrder: string[] = [];
    let verifyAttempt = 0;
    const runtimeRefreshVerify = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--tenant",
        tenantDir,
        "--credential-slot",
        "live-but-rejected",
        "--refresh-on-expiry",
        "--restricted",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-refresh-runtime",
          secretStore: store,
          createLoginTransport: async () => makeVerifyLoginTransport(runtimeRefreshOrder, "refreshed-verify-cookie-222"),
          waitForUserReady: async () => {},
          onPrompt: () => {},
          createTransport: async () => {
            verifyAttempt++;
            runtimeRefreshOrder.push(`headless-${verifyAttempt}`);
            if (verifyAttempt === 1) {
              const wallListeners = new Map<string, ((p: Record<string, unknown>, s?: string) => void)[]>();
              return {
                async send(method, _params = {}, sessionId) {
                  if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
                  if (method === "Target.createTarget") return { targetId: "t-1" };
                  if (method === "Target.attachToTarget") return { sessionId: "s-1" };
                  if (method === "Page.navigate") {
                    for (const fn of wallListeners.get("Network.responseReceived") ?? []) {
                      fn({ requestId: "r-wall", frameId: "f-1", type: "Document", response: { url: "https://staging.example.com/login", status: 200 } }, sessionId);
                    }
                    return { frameId: "f-1" };
                  }
                  return {};
                },
                on(method, listener) {
                  const list = wallListeners.get(method) ?? [];
                  list.push(listener);
                  wallListeners.set(method, list);
                },
                async close() {
                  runtimeRefreshOrder.push("headless-1-closed");
                },
              } satisfies CdpTransport;
            }
            return new FakeTransport();
          },
          now: () => "2026-12-23T12:00:00Z",
          sessionDriver: async ({ mcp }) => {
            const shot = await mcp.handleRequest({ id: 1, method: "tools/call", params: { name: "screenshot", arguments: { label: "ok2" } } });
            const parsedShot = JSON.parse(((shot?.result as { content: { text: string }[] }).content[0]!).text) as { sha256: string };
            await mcp.handleRequest({
              id: 2,
              method: "tools/call",
              params: {
                name: "report_check",
                arguments: { id: "chk-refreshed-2", text: "Authed after wall refresh", source: "ticket", outcome: "passed", basis: "seen", evidence_hashes: [parsedShot.sha256], reason: "ok" },
              },
            });
            return { end: "completed", model: "claude-sonnet-4-6", summary: "ok", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(runtimeRefreshVerify.code, 0, runtimeRefreshVerify.stderr);
    assert.deepEqual(runtimeRefreshOrder, ["headless-1", "headless-1-closed", "visible-closed", "headless-2"]);
    const runtimeVerifyOut = JSON.parse(runtimeRefreshVerify.stdout) as { sessionRefreshed: boolean };
    assert.equal(runtimeVerifyOut.sessionRefreshed, true);

    // 4c. Cancelled runtime refresh cleans up orphaned runDir (no empty directory left behind)
    const cancelledVerify = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--tenant",
        tenantDir,
        "--credential-slot",
        "live-but-rejected",
        "--refresh-on-expiry",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-refresh-cancelled",
          secretStore: store,
          createLoginTransport: async () => makeVerifyLoginTransport([], "unused"),
          waitForUserReady: async () => {
            throw new Error("Interactive login cancelled by user (SIGINT)");
          },
          onPrompt: () => {},
          createTransport: async () => {
            const wallListeners = new Map<string, ((p: Record<string, unknown>, s?: string) => void)[]>();
            return {
              async send(method, _params = {}, sessionId) {
                if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
                if (method === "Target.createTarget") return { targetId: "t-1" };
                if (method === "Target.attachToTarget") return { sessionId: "s-1" };
                if (method === "Page.navigate") {
                  for (const fn of wallListeners.get("Network.responseReceived") ?? []) {
                    fn({ requestId: "r-wall", frameId: "f-1", type: "Document", response: { url: "https://staging.example.com/login", status: 200 } }, sessionId);
                  }
                  return { frameId: "f-1" };
                }
                return {};
              },
              on(method, listener) {
                const list = wallListeners.get(method) ?? [];
                list.push(listener);
                wallListeners.set(method, list);
              },
              async close() {},
            } satisfies CdpTransport;
          },
          now: () => "2026-12-23T12:00:00Z",
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(cancelledVerify.code, 1);
    assert.equal(existsSync(join(tenantDir, "runs", "verify-refresh-cancelled")), false, "cancelled refresh must not leave orphaned runDir");
  });

  test("executes declarative formLogin before agent connects and fails closed as blocked-or-not-assessed on failure (#31)", async () => {
    const tenantDir = join(dir, "tenant-form-verify");
    const cfgPath = join(dir, "form-login-fieldstation.json");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        version: "1",
        profiles: {
          staging: {
            origin: "https://staging.example.com",
            formLogin: {
              url: "/login",
              usernameSelector: "#email",
              passwordSelector: "#password",
              submitSelector: "#submit",
              postLoginUrl: "/dashboard",
              postLoginSelector: "#app-ready",
            },
          },
        },
      }),
    );

    const store = new MemorySecretStore();

    // 1. Missing formLogin credentials in slot -> blocked-or-not-assessed before launching Chrome or agent
    let agentInvoked = false;
    const missingCreds = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--config",
        cfgPath,
        "--profile",
        "staging",
        "--tenant",
        tenantDir,
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-form-missing",
          secretStore: store,
          now: () => "2026-12-23T12:00:00Z",
          sessionDriver: async () => {
            agentInvoked = true;
            return { end: "completed", model: "claude-sonnet-4-6", summary: "ok", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(missingCreds.code, 1);
    assert.equal(agentInvoked, false);
    const missingOut = JSON.parse(missingCreds.stdout) as {
      grade: { claim: string };
      sessionBlocked: boolean;
      bundlePath: string;
    };
    assert.equal(missingOut.grade.claim, "blocked-or-not-assessed");
    assert.equal(missingOut.sessionBlocked, true);

    // 2. Valid formLogin credentials -> executes before agent, excludes login trace from replay/bundle
    await saveAccessToKeyring(store, "staging-form", {
      allowedOrigins: ["https://staging.example.com"],
      formLogin: { username: "qa@staging.test", password: "SecretFormPassword!99" },
    });

    const events: string[] = [];
    const formListeners = new Map<string, ((p: Record<string, unknown>, s?: string) => void)[]>();
    let currentUrl = "about:blank";
    let submitted = false;
    const formTransport: CdpTransport = {
      async send(method, params = {}, sessionId) {
        if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
        if (method === "Target.createTarget") return { targetId: "t-1" };
        if (method === "Target.attachToTarget") return { sessionId: "s-1" };
        if (method === "Page.navigate") {
          currentUrl = String(params.url ?? "about:blank");
          events.push(`nav:${currentUrl}`);
          for (const fn of formListeners.get("Network.responseReceived") ?? []) {
            fn({ requestId: "r-doc", frameId: "f-1", type: "Document", response: { url: currentUrl, status: 200 } }, sessionId);
          }
          return { frameId: "f-1" };
        }
        if (method === "Input.insertText") {
          events.push("insertText");
          return {};
        }
        if (method === "Page.captureScreenshot") {
          return { data: Buffer.from("form-verified-png").toString("base64") };
        }
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr === SHOWN_IN_FRAME_EXPR) return { result: { value: "Authenticated dashboard" } };
          if (expr.includes("querySelectorAll('meta')")) {
            return { result: { value: { url: currentUrl, contents: [HEAD_SHA] } } };
          }
          if (expr.includes("localStorage.length")) return { result: { value: [] } };
          if (expr.includes("HTMLInputElement.prototype")) return { result: { value: true } };
          if (expr.includes("el.click()")) {
            submitted = true;
            currentUrl = "https://staging.example.com/dashboard";
            events.push("submit-clicked");
            return { result: { value: true } };
          }
          if (expr.includes("selectorPresent")) {
            return { result: { value: { origin: "https://staging.example.com", href: currentUrl, selectorPresent: submitted } } };
          }
        }
        return {};
      },
      on(method, listener) {
        const list = formListeners.get(method) ?? [];
        list.push(listener);
        formListeners.set(method, list);
      },
      async close() {},
    };

    const formOkRes = await runCli(
      [
        "verify",
        "https://staging.example.com/dashboard",
        "--config",
        cfgPath,
        "--profile",
        "staging",
        "--credential-slot",
        "staging-form",
        "--restricted",
        "--tenant",
        tenantDir,
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "verify-form-ok",
          secretStore: store,
          transport: formTransport,
          formLoginTimeoutMs: 1_000,
          now: () => "2026-12-23T12:05:00Z",
          sessionDriver: async ({ mcp }) => {
            events.push("agent-started");
            const shotResp = await mcp.handleRequest({
              id: 1,
              method: "tools/call",
              params: { name: "screenshot", arguments: { label: "post-form-login" } },
            });
            const parsedShot = JSON.parse(
              ((shotResp?.result as { content: { text: string }[] }).content[0]!).text,
            ) as { sha256: string };
            await mcp.handleRequest({
              id: 2,
              method: "tools/call",
              params: {
                name: "report_check",
                arguments: {
                  id: "chk-form",
                  text: "Authenticated dashboard renders",
                  source: "ticket",
                  outcome: "passed",
                  basis: "seen",
                  evidence_hashes: [parsedShot.sha256],
                },
              },
            });
            return { end: "completed", model: "claude-sonnet-4-6", summary: "verified", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(formOkRes.code, 0, formOkRes.stderr);
    assert.ok(events.indexOf("submit-clicked") < events.indexOf("agent-started"), "form login must complete before agent connects");
    const formOkOut = JSON.parse(formOkRes.stdout) as { bundlePath: string; replayPath: string };
    const formReplayRaw = readFileSync(formOkOut.replayPath, "utf8");
    const formBundleRaw = readFileSync(formOkOut.bundlePath, "utf8");
    assert.equal(formReplayRaw.includes("/login"), false, "login URL must not appear in replay.json");
    assert.equal(formReplayRaw.includes("SecretFormPassword!99"), false);
    assert.equal(formReplayRaw.includes("qa@staging.test"), false);
    assert.equal(formBundleRaw.includes("SecretFormPassword!99"), false);
  });

  test("fst verify --auto-url discovers SHA-bound preview URL, resists stale local ledger & unsafe origins, and enforces keyring origin binding (#40)", async () => {
    const HEAD_SHA_40 = HEAD_SHA;
    const STALE_SHA_40 = "0000000000000000000000000000000000000009";
    const tenantDir = join(dir, "tenant-auto-url");
    const cfgPath = join(dir, "auto-url-fieldstation.json");
    writeFileSync(
      cfgPath,
      JSON.stringify({
        version: "1",
        profiles: {
          local: {
            origin: "http://127.0.0.1:5173",
          },
          ipv6: {
            origin: "http://[::1]:5173",
          },
          preview: {
            origin: "https://staging.example.com",
            allowedPreviewHosts: ["*.vercel.app"],
            environment: "Preview",
            formLogin: {
              url: "/login",
              usernameSelector: "#email",
              passwordSelector: "#password",
              submitSelector: "#submit",
              postLoginUrl: "/dashboard",
            },
          },
        },
      }),
    );

    // Seed a real STALE local ledger entry for acme/shop#42 at STALE_SHA_40 via `fst collect`,
    // simulating a developer who collected earlier and then pushed HEAD_SHA_40.
    // `--auto-url` must still resolve the live PR head SHA from GitHub rather than using STALE_SHA_40.
    const staleResponses = buildPrResponses(42, STALE_SHA_40);
    let staleRand = 0;
    const staleCollectRes = await runCli(["collect", "acme/shop#42", "--tenant", tenantDir], {
      cwd: dir,
      env: { GITHUB_TOKEN: "test-token" },
      resolveToken: () => "test-token",
      collectDeps: {
        now: () => "2026-12-28T00:00:00Z",
        random: () => String(++staleRand).padStart(12, "0"),
        fetchFn: async (url) => {
          const req = `GET ${url.slice(apiRoot.length)}`;
          const r = staleResponses.get(req) ?? { status: 404, body: { message: "Not Found" } };
          return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
        },
      },
    });
    assert.equal(staleCollectRes.code, 0, staleCollectRes.stderr);

    // Negative CLI argument checks
    const autoOnUrl = await runCli(["verify", "https://staging.example.com", "--auto-url"], { cwd: dir });
    assert.equal(autoOnUrl.code, 2);
    assert.match(autoOnUrl.stderr, /--auto-url requires a PR reference/);

    const autoPlusUrl = await runCli(
      ["verify", "acme/shop#42", "--auto-url", "--url", "https://staging.example.com"],
      { cwd: dir },
    );
    assert.equal(autoPlusUrl.code, 2);
    assert.match(autoPlusUrl.stderr, /Cannot combine --auto-url/);

    const orphanEnv = await runCli(
      ["verify", "acme/shop#42", "--url", "https://staging.example.com", "--environment", "Preview"],
      { cwd: dir },
    );
    assert.equal(orphanEnv.code, 2);
    assert.match(orphanEnv.stderr, /--environment requires --auto-url/);

    const fakeGitHubFetch = async (url: string) => {
      const path = url.replace("https://api.github.com", "");
      const body =
        path === "/repos/acme/shop/pulls/42"
          ? { head: { sha: HEAD_SHA_40 } }
          : path === `/repos/acme/shop/deployments?sha=${HEAD_SHA_40}&per_page=100`
            ? [
                { id: 500, sha: HEAD_SHA_40, environment: "Preview", created_at: "2026-12-29T09:59:00Z" },
                { id: 501, sha: HEAD_SHA_40, environment: "Preview", created_at: "2026-12-29T10:00:00Z" },
              ]
            : path === "/repos/acme/shop/deployments/500/statuses?per_page=100"
              ? [
                  // Even if a deployment points at profile.origin or 127.0.0.1, neither is in allowedPreviewHosts
                  { id: 900, state: "success", environment_url: "https://staging.example.com", created_at: "2026-12-29T09:59:30Z" },
                ]
              : path === "/repos/acme/shop/deployments/501/statuses?per_page=100"
                ? [{ id: 901, state: "success", environment_url: "https://shop-pr-42.vercel.app", created_at: "2026-12-29T10:01:00Z" }]
                : null;
      return {
        status: body !== null ? 200 : 404,
        headers: { get: () => null },
        text: async () => JSON.stringify(body ?? { message: "Not Found" }),
      };
    };

    // Credential slot bound to a DIFFERENT origin fails closed against discovered preview origin
    const store = new MemorySecretStore();
    await saveAccessToKeyring(store, "wrong-slot", {
      allowedOrigins: ["https://staging.example.com"],
      headers: { "x-vercel-protection-bypass": "bypass-secret-value" },
    });
    const wrongOriginRes = await runCli(
      [
        "verify",
        "acme/shop#42",
        "--auto-url",
        "--profile",
        "preview",
        "--config",
        cfgPath,
        "--tenant",
        tenantDir,
        "--credential-slot",
        "wrong-slot",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice", GITHUB_TOKEN: "test-token" },
        resolveToken: () => "test-token",
        verifyRuntime: {
          secretStore: store,
          fetchFn: fakeGitHubFetch,
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(wrongOriginRes.code, 1);
    assert.match(wrongOriginRes.stderr, /cannot be used for https:\/\/shop-pr-42\.vercel\.app/i);

    // Unrestricted keyring slot (missing allowedOrigins) fails closed when --auto-url matched via wildcard
    await store.set(
      "slot:unrestricted-slot",
      JSON.stringify({ headers: { "x-vercel-protection-bypass": "bypass-secret-value" } }),
    );
    const unrestrictedRes = await runCli(
      [
        "verify",
        "acme/shop#42",
        "--auto-url",
        "--config",
        cfgPath,
        "--tenant",
        tenantDir,
        "--credential-slot",
        "unrestricted-slot",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice", GITHUB_TOKEN: "test-token" },
        resolveToken: () => "test-token",
        verifyRuntime: {
          secretStore: store,
          fetchFn: fakeGitHubFetch,
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(unrestrictedRes.code, 1);
    assert.match(unrestrictedRes.stderr, /no explicit allowedOrigins binding/i);

    // Credential slot bound to the discovered preview origin succeeds end-to-end, warns about stale ledger & skipped formLogin, and verifies live head SHA!
    await saveAccessToKeyring(store, "vercel-pr-42", {
      allowedOrigins: ["https://shop-pr-42.vercel.app"],
      headers: { "x-vercel-protection-bypass": "bypass-secret-value" },
    });

    const autoRes = await runCli(
      [
        "verify",
        "acme/shop#42",
        "--auto-url",
        "--profile",
        "preview",
        "--config",
        cfgPath,
        "--tenant",
        tenantDir,
        "--credential-slot",
        "vercel-pr-42",
        "--restricted",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice", GITHUB_TOKEN: "test-token" },
        resolveToken: () => "test-token",
        verifyRuntime: {
          runId: "verify-auto-url-01",
          secretStore: store,
          fetchFn: fakeGitHubFetch,
          transport: new FakeTransport(),
          now: () => "2026-12-29T10:05:00Z",
          sessionDriver: async ({ mcp }) => {
            const shot = await mcp.handleRequest({
              id: 1,
              method: "tools/call",
              params: { name: "screenshot", arguments: { label: "preview" } },
            });
            const parsedShot = JSON.parse(
              ((shot?.result as { content: { text: string }[] }).content[0]!).text,
            ) as { sha256: string };
            await mcp.handleRequest({
              id: 2,
              method: "tools/call",
              params: {
                name: "report_check",
                arguments: {
                  id: "chk-preview",
                  text: "Preview loads on head SHA",
                  source: "ticket",
                  outcome: "passed",
                  basis: "seen",
                  evidence_hashes: [parsedShot.sha256],
                  reason: "Saw preview page rendered on head SHA",
                },
              },
            });
            return { end: "completed", model: "claude-sonnet-4-6", summary: "ok", exitCode: 0 };
          },
        } satisfies VerifyRuntime,
      },
    );
    assert.equal(autoRes.code, 0, autoRes.stderr);
    assert.match(autoRes.stderr, /Local ledger head 0000000 differs from live PR head/);
    assert.match(autoRes.stderr, /Auto-discovered preview URL \(deployment:Preview\): https:\/\/shop-pr-42\.vercel\.app/);
    assert.match(autoRes.stderr, /Skipping profile "preview" formLogin/);
    const autoOut = JSON.parse(autoRes.stdout) as {
      bundlePath: string;
      grade: { claim: string; revision: string };
    };
    const bundle = JSON.parse(readFileSync(autoOut.bundlePath, "utf8")) as {
      change: { head_sha: string; checked_sha: string; pr_head_served: boolean };
    };
    assert.equal(bundle.change.head_sha, HEAD_SHA_40);
    assert.equal(bundle.change.checked_sha, HEAD_SHA_40);
    assert.equal(bundle.change.pr_head_served, true);
    assert.equal(autoOut.grade.claim, "reported-pass", JSON.stringify(autoOut));
  });

  test("AGENTS.md DAG: only lazy-loaded local CLI commands import @fieldstationsh/verifier", () => {
    const cliSrcDir = new URL("../src/", import.meta.url);
    const cliFiles = readdirSync(cliSrcDir, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts"));
    const importVerifier = /(?:from|import\s*\()\s*["'](?:@fieldstationsh\/verifier|[^"']*packages\/verifier)/;
    const importers = cliFiles.filter((f) => importVerifier.test(readFileSync(new URL(f, cliSrcDir), "utf8"))).sort();
    assert.deepEqual(importers, [
      "creds-command.ts",
      "doctor-verifier.ts",
      "retest-command.ts",
      "triage-command.ts",
      "verify-command.ts",
    ]);
  });
});
