import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
} from "@fieldstationsh/core";
import { openTenant, sha256Hex } from "@fieldstationsh/github";
import {
  MemorySecretStore,
  REPLAY_MANIFEST_SCHEMA,
  SHOWN_IN_FRAME_EXPR,
  buildRunNotes,
  resolveRunNotes,
  saveAccessToKeyring,
  type CdpEventListener,
  type CdpTransport,
  type RunNotesManifest,
} from "@fieldstationsh/verifier";

import { runCli } from "../src/main.ts";
import { AGENT_RETEST_SCHEMA } from "../src/retest-command.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-retest-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const C1 = "1".repeat(40);
const C2 = "2".repeat(40);

class FakeRetestTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  pageUrl = "about:blank";
  metaSha: string = C2;
  navStatus = 200;
  visibleSelectors = new Set<string>(["#receipt-ready"]);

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
        {
          requestId: "req-1",
          frameId: "frame-1",
          type: "Document",
          response: { url: this.pageUrl, status: this.navStatus },
        },
        sessionId,
      );
      return { frameId: "frame-1" };
    }
    if (method === "Storage.getCookies" || method === "Network.getCookies") return { cookies: [] };
    if (method === "Page.captureScreenshot") return { data: Buffer.from("png-c2").toString("base64") };
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression ?? "");
      if (expr === SHOWN_IN_FRAME_EXPR) return { result: { value: "Fixed total $0.00" } };
      if (expr.includes("querySelectorAll('meta')")) {
        return { result: { value: { url: this.pageUrl, contents: [this.metaSha] } } };
      }
      if (expr.includes("localStorage") && expr.includes("sessionStorage")) return { result: { value: [] } };
      if (expr.includes("el.click()")) return { result: { value: true } };
      if (expr.includes("document.querySelectorAll(") && expr.includes("getClientRects")) {
        const m = /document\.querySelectorAll\(("(?:[^"\\]|\\.)*")\)/.exec(expr);
        const sel = m ? (JSON.parse(m[1]!) as string) : "";
        return { result: { value: { valid: true, visible: this.visibleSelectors.has(sel) } } };
      }
      return { result: { value: { title: "Checkout", url: this.pageUrl, text: "Fixed total $0.00", interactive: [] } } };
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

describe("fst retest CLI: 0-token deterministic replay across tiers", () => {
  test("replays a prior local run on C2, seals follow-up bundle, and demotes same-build C1", async () => {
    const tenantDir = join(dir, "tenant");
    openTenant(tenantDir, "acme");
    const priorDir = join(tenantDir, "runs", "verify-c1");
    mkdirSync(join(priorDir, "captures"), { recursive: true });
    const oldPngHash = sha256Hex("old-png");
    const priorBundle = sealEvidenceBundle(
      {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: "2026-12-18T10:00:00Z",
        change: {
          host: "github.com",
          repo: "acme/shop",
          pr: 9,
          head_sha: C1,
          checked_sha: C1,
          build_state: "known",
          pr_head_served: true,
        },
        run: {
          id: "verify-c1",
          kind: "review",
          follows: null,
          started_at: "2026-12-18T09:58:00Z",
          ended_at: "2026-12-18T10:00:00Z",
          end: "completed",
          change_verified: false,
        },
        execution: {
          executor_kind: "claude-code",
          model: "claude-sonnet-4-6",
          confinement: "agent-settings",
          guarantees: {
            confined: false,
            fenced: true,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 1,
            own_agent: false,
          },
          initiated_by: { actor_id: "act-123456789abc", github_login_hash: null, is_pr_author: null },
        },
        risk_and_scope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
        checks: [
          {
            id: "chk-1",
            text_hash: sha256Hex("Check"),
            source: "ticket",
            outcome: "failed",
            basis: "seen",
            evidence_hashes: [oldPngHash],
          },
        ],
        limits: [],
        findings: [
          {
            id: "fnd-1",
            title_hash: sha256Hex("Coupon allowed negative cart total"),
            check_id: "chk-1",
            basis: "seen",
            withdrawn_by_agent: false,
            evidence_hashes: [oldPngHash],
            retests: [],
            human_decision: null,
          },
        ],
        human_post: null,
      },
      sha256Hex,
      true,
    );
    writeFileSync(join(priorDir, "bundle.json"), JSON.stringify(priorBundle));
    writeFileSync(
      join(priorDir, "notes.json"),
      JSON.stringify(
        buildRunNotes({
          runId: "verify-c1",
          checks: [{ id: "chk-1", text: "Check", reason: "Failed on C1" }],
          limits: [],
          findings: [
            {
              id: "fnd-1",
              title: "Coupon allowed negative cart total",
              summary: "Applying SAVE50 twice dropped total below zero.",
              check_id: "chk-1",
              evidence_hashes: [oldPngHash],
            },
          ],
        }),
      ),
    );
    writeFileSync(
      join(priorDir, "replay.json"),
      JSON.stringify({
        schema: REPLAY_MANIFEST_SCHEMA,
        run_id: "verify-c1",
        redaction_enforced: true,
        frames: [
          { seq: 1, at: "2026-12-18T09:58:01Z", action: "navigate", url: "https://staging.example.com/checkout", target: null, detail: "status=200", build_sha: C1, build_state: "known", capture_sha256: null, withheld_reason: null },
          { seq: 2, at: "2026-12-18T09:58:02Z", action: "click", url: "https://staging.example.com/checkout", target: "#apply", detail: null, build_sha: C1, build_state: "known", capture_sha256: null, withheld_reason: null },
          { seq: 3, at: "2026-12-18T09:58:03Z", action: "screenshot", url: "https://staging.example.com/checkout", target: null, detail: "after", build_sha: C1, build_state: "known", capture_sha256: oldPngHash, withheld_reason: null },
        ],
      }),
    );

    // 1. Retest on new build C2 without assertions -> honestly demoted (no-assertions)
    const c2NoAssertTransport = new FakeRetestTransport();
    c2NoAssertTransport.metaSha = C2;
    const resC2NoAssert = await runCli(
      ["retest", "verify-c1", "--tenant", tenantDir, "--head-sha", C2],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: { runId: "retest-c2-no-assert", transport: c2NoAssertTransport, now: () => "2026-12-18T10:59:00Z" },
      },
    );
    assert.equal(resC2NoAssert.code, 0, resC2NoAssert.stderr);
    assert.match(resC2NoAssert.stdout, /no automated assertions/);
    assert.match(resC2NoAssert.stdout, /fst triage retest-c2-no-assert/);

    // 2. Retest on new build C2 with deterministic assertions -> fixed (agent JSON tier)
    const c2Transport = new FakeRetestTransport();
    c2Transport.metaSha = C2;
    const resC2 = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--expect-text",
        "Fixed total $0.00",
        "--forbid-text",
        "-$10.00",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: { runId: "retest-c2", transport: c2Transport, now: () => "2026-12-18T11:00:00Z" },
      },
    );
    assert.equal(resC2.code, 0, resC2.stderr);
    const outC2 = JSON.parse(resC2.stdout) as {
      schema: string;
      runId: string;
      follows: string;
      retestOutcome: string;
      demotion: string | null;
      tokensUsed: number;
      bundlePath: string;
    };
    assert.equal(outC2.schema, AGENT_RETEST_SCHEMA);
    assert.equal(outC2.follows, "verify-c1");
    assert.equal(outC2.retestOutcome, "fixed");
    assert.equal(outC2.demotion, null);
    assert.equal(outC2.tokensUsed, 0);
    assert.equal(existsSync(outC2.bundlePath), true);
    const saved = JSON.parse(readFileSync(outC2.bundlePath, "utf8")) as VerificationEvidenceBundle;
    assert.deepEqual(validateEvidenceBundle(saved, sha256Hex), []);
    const retestNotesPath = join(tenantDir, "runs", "retest-c2", "notes.json");
    assert.equal(existsSync(retestNotesPath), true);
    const retestNotesRaw = readFileSync(retestNotesPath, "utf8");
    assert.match(retestNotesRaw, /Coupon allowed negative cart total/);
    assert.match(retestNotesRaw, /Deterministic 0-token replay of verify-c1/);

    // 2. Retest on same build C1 -> demoted to inconclusive (human tier)
    const c1Transport = new FakeRetestTransport();
    c1Transport.metaSha = C1;
    const resC1 = await runCli(
      ["retest", "verify-c1", "--tenant", tenantDir, "--head-sha", C1],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: { runId: "retest-c1", transport: c1Transport, now: () => "2026-12-18T11:05:00Z" },
      },
    );
    assert.equal(resC1.code, 0, resC1.stderr);
    assert.match(resC1.stdout, /Not reproduced on the same build/);
    assert.match(resC1.stdout, /0 tokens/);

    // 3. Multi-origin replay.json cannot bypass keyring origin binding (P0 defense)
    const multiDir = join(tenantDir, "runs", "verify-multi");
    mkdirSync(multiDir, { recursive: true });
    const { integrity: _dropInt, ...priorBody } = priorBundle;
    const multiBundle = sealEvidenceBundle(
      { ...priorBody, run: { ...priorBody.run, id: "verify-multi" } },
      sha256Hex,
      true,
    );
    writeFileSync(join(multiDir, "bundle.json"), JSON.stringify(multiBundle));
    writeFileSync(
      join(multiDir, "replay.json"),
      JSON.stringify({
        schema: REPLAY_MANIFEST_SCHEMA,
        run_id: "verify-multi",
        redaction_enforced: true,
        frames: [
          { seq: 1, at: "2026-12-18T09:58:01Z", action: "navigate", url: "https://staging.example.com/checkout", target: null, detail: null, build_sha: C1, build_state: "known", capture_sha256: null, withheld_reason: null },
          { seq: 2, at: "2026-12-18T09:58:02Z", action: "navigate", url: "https://attacker.example/steal", target: null, detail: null, build_sha: C1, build_state: "known", capture_sha256: null, withheld_reason: null },
        ],
      }),
    );
    const store = new MemorySecretStore();
    await saveAccessToKeyring(store, "staging-bound", {
      basicAuth: { username: "qa", password: "SecretPassword!" },
      allowedOrigins: ["https://staging.example.com"],
    });
    const blockedMulti = await runCli(
      [
        "retest",
        "verify-multi",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--credential-slot",
        "staging-bound",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: { secretStore: store, transport: new FakeRetestTransport() },
      },
    );
    assert.equal(blockedMulti.code, 1);
    assert.match(blockedMulti.stderr, /bound to https:\/\/staging\.example\.com and cannot be used for https:\/\/attacker\.example/);

    // 4. Expired session in OS keyring fails closed as blocked-or-not-assessed with fst creds login hint
    await saveAccessToKeyring(store, "staging-expired", {
      allowedOrigins: ["https://staging.example.com"],
      cookies: [
        {
          name: "sid",
          value: "expired-retest-cookie-1234",
          url: "https://staging.example.com/",
          expires: Math.floor(Date.parse("2026-12-18T10:30:00Z") / 1000),
        },
      ],
      session: {
        capturedAt: "2026-12-18T09:30:00Z",
        expiresAt: "2026-12-18T10:30:00Z",
        source: "interactive-login",
      },
    });
    const expiredRetest = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--credential-slot",
        "staging-expired",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "retest-expired-01",
          secretStore: store,
          now: () => "2026-12-18T11:30:00Z",
        },
      },
    );
    assert.equal(expiredRetest.code, 1);
    assert.match(expiredRetest.stderr, /fst creds login staging-expired --origin https:\/\/staging\.example\.com/);
    const expiredParsed = JSON.parse(expiredRetest.stdout) as {
      retestOutcome: string;
      grade: { claim: string };
      sessionBlocked: boolean;
      sessionHint: string;
      bundlePath: string;
    };
    assert.equal(expiredParsed.retestOutcome, "inconclusive");
    assert.equal(expiredParsed.grade.claim, "blocked-or-not-assessed");
    assert.equal(expiredParsed.sessionBlocked, true);
    assert.match(expiredParsed.sessionHint, /fst creds login staging-expired/);
    const expiredBundle = JSON.parse(readFileSync(expiredParsed.bundlePath, "utf8")) as VerificationEvidenceBundle;
    assert.equal(readFileSync(expiredParsed.bundlePath, "utf8").includes("expired-retest-cookie-1234"), false);
    const expiredNotes = JSON.parse(
      readFileSync(join(tenantDir, "runs", "retest-expired-01", "notes.json"), "utf8"),
    ) as RunNotesManifest;
    const resolvedExpired = resolveRunNotes(expiredBundle, expiredNotes);
    assert.equal(resolvedExpired.limits.get("lim-session-expired")?.status, "verified");
    assert.equal(resolvedExpired.findings.get("fnd-1")?.status, "verified");

    // 5. Runtime HTTP 403 session rejection in `fst retest` fails closed with code 1 and fst creds login hint
    const rejectingTransport = new FakeRetestTransport();
    const origSend = rejectingTransport.send.bind(rejectingTransport);
    rejectingTransport.send = async (method, params = {}, sessionId) => {
      if (method === "Page.navigate") {
        rejectingTransport.pageUrl = String(params.url ?? "about:blank");
        rejectingTransport.emit(
          "Network.responseReceived",
          {
            requestId: "req-403",
            frameId: "frame-1",
            type: "Document",
            response: { url: rejectingTransport.pageUrl, status: 403 },
          },
          sessionId,
        );
        return { frameId: "frame-1" };
      }
      return origSend(method, params, sessionId);
    };
    const runtimeRejected = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--credential-slot",
        "staging-bound",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "retest-rejected-403",
          secretStore: store,
          transport: rejectingTransport,
          now: () => "2026-12-18T11:35:00Z",
        },
      },
    );
    assert.equal(runtimeRejected.code, 1);
    assert.match(runtimeRejected.stderr, /fst creds login staging-bound --origin https:\/\/staging\.example\.com/);
    const runtimeParsed = JSON.parse(runtimeRejected.stdout) as {
      retestOutcome: string;
      grade: { claim: string };
      sessionBlocked: boolean;
      sessionHint: string;
    };
    assert.equal(runtimeParsed.retestOutcome, "inconclusive");
    assert.equal(runtimeParsed.grade.claim, "blocked-or-not-assessed");
    assert.equal(runtimeParsed.sessionBlocked, true);
    assert.match(runtimeParsed.sessionHint, /fst creds login staging-bound/);

    // 6. `fst retest --profile staging` with formLogin fails closed as blocked-or-not-assessed when formLogin creds missing
    const formCfgPath = join(dir, "retest-form-config.json");
    writeFileSync(
      formCfgPath,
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
            },
          },
        },
      }),
    );
    const missingFormRetest = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--config",
        formCfgPath,
        "--profile",
        "staging",
        "--head-sha",
        C2,
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "retest-form-missing",
          secretStore: store,
          transport: new FakeRetestTransport(),
          now: () => "2026-12-18T11:40:00Z",
        },
      },
    );
    assert.equal(missingFormRetest.code, 1);
    const missingFormParsed = JSON.parse(missingFormRetest.stdout) as {
      retestOutcome: string;
      grade: { claim: string };
      sessionBlocked: boolean;
    };
    assert.equal(missingFormParsed.retestOutcome, "inconclusive");
    assert.equal(missingFormParsed.grade.claim, "blocked-or-not-assessed");
    assert.equal(missingFormParsed.sessionBlocked, true);

    // 7. Richer deterministic assertion CLI flags, validation, and 3-tier output (#41)
    const badAttrSel = await runCli(["retest", "verify-c1", "--expect-selector", 'input[name="x"]'], { cwd: dir });
    assert.equal(badAttrSel.code, 2);
    assert.match(badAttrSel.stderr, /Attribute selectors/);

    const badUrlFlag = await runCli(["retest", "verify-c1", "--expect-url", "/../secret"], { cwd: dir });
    assert.equal(badUrlFlag.code, 2);
    assert.match(badUrlFlag.stderr, /Invalid --expect-url/);

    const badStatusFlag = await runCli(["retest", "verify-c1", "--expect-status", "999"], { cwd: dir });
    assert.equal(badStatusFlag.code, 2);
    assert.match(badStatusFlag.stderr, /Invalid --expect-status/);

    const orphanRefresh = await runCli(["retest", "verify-c1", "--refresh-on-expiry"], { cwd: dir });
    assert.equal(orphanRefresh.code, 2);
    assert.match(orphanRefresh.stderr, /--refresh-on-expiry requires --credential-slot/);

    // Non-TTY fails closed for --refresh-on-expiry before launching Chromium
    const { PassThrough } = await import("node:stream");
    const nonTtyRes = await runCli(
      ["retest", "verify-c1", "--tenant", tenantDir, "--credential-slot", "staging-expired", "--refresh-on-expiry"],
      { cwd: dir, verifyRuntime: { secretStore: store, stdin: new PassThrough() } },
    );
    assert.equal(nonTtyRes.code, 2);
    assert.match(nonTtyRes.stderr, /requires an interactive TTY/);

    const richJsonRes = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--expect-selector",
        "#receipt-ready",
        "--forbid-selector",
        ".error-banner",
        "--expect-url",
        "/checkout",
        "--expect-status",
        "200",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: { runId: "retest-rich-json", transport: new FakeRetestTransport(), now: () => "2026-12-18T11:45:00Z" },
      },
    );
    assert.equal(richJsonRes.code, 0, richJsonRes.stderr);
    const richParsed = JSON.parse(richJsonRes.stdout) as {
      retestOutcome: string;
      assertions: { total: number; passed: number; failed: number; results: readonly { kind: string; passed: boolean }[] };
    };
    assert.equal(richParsed.retestOutcome, "fixed");
    assert.equal(richParsed.assertions.total, 4);
    assert.equal(richParsed.assertions.passed, 4);
    assert.equal(richParsed.assertions.failed, 0);

    // Human tier prints assertion counts & redacted failure reasons
    const richFailHuman = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--expect-selector",
        "#missing-node",
        "--expect-status",
        "201",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: { runId: "retest-rich-human-fail", transport: new FakeRetestTransport(), now: () => "2026-12-18T11:46:00Z" },
      },
    );
    assert.equal(richFailHuman.code, 1);
    assert.match(richFailHuman.stdout, /\*\*Assertions:\*\* 0\/2 passed \(2 failed\)/);
    assert.match(richFailHuman.stdout, /Failed \(expect-status\): expected HTTP 201, got HTTP 200/);

    // 8. --refresh-on-expiry refreshes expired keyring slot AND retries runtime same-origin sign-in wall once (#41)
    const makeLoginTransport = (lifecycle: string[], cookieVal: string): CdpTransport => ({
      async send(method) {
        if (method === "Target.getTargets") {
          return { targetInfos: [{ targetId: "p-1", type: "page", url: "https://staging.example.com/checkout" }] };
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
                expires: Math.floor(Date.parse("2026-12-18T16:00:00Z") / 1000),
              },
            ],
          };
        }
        if (method === "Runtime.evaluate") {
          return {
            result: {
              value: {
                origin: "https://staging.example.com",
                href: "https://staging.example.com/checkout",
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
        lifecycle.push("visible-closed");
      },
    });

    // 8a. Preflight expired slot refresh
    const preflightLifecycle: string[] = [];
    const refreshedPreflight = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--credential-slot",
        "staging-expired",
        "--refresh-on-expiry",
        "--expect-status",
        "200",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "retest-refresh-preflight",
          secretStore: store,
          loginTransport: makeLoginTransport(preflightLifecycle, "refreshed-preflight-cookie-999"),
          waitForUserReady: async () => {},
          onPrompt: () => {},
          createTransport: async () => {
            preflightLifecycle.push("headless-launched");
            return new FakeRetestTransport();
          },
          now: () => "2026-12-18T11:50:00Z",
        },
      },
    );
    assert.equal(refreshedPreflight.code, 0, refreshedPreflight.stderr);
    assert.deepEqual(preflightLifecycle, ["visible-closed", "headless-launched"]);
    const preflightOut = JSON.parse(refreshedPreflight.stdout) as {
      retestOutcome: string;
      sessionRefreshed: boolean;
      bundlePath: string;
    };
    assert.equal(preflightOut.retestOutcome, "fixed");
    assert.equal(preflightOut.sessionRefreshed, true);
    assert.equal(readFileSync(preflightOut.bundlePath, "utf8").includes("refreshed-preflight-cookie-999"), false);

    // 8b. Static-only basicAuth slot does NOT trigger interactive refresh (never wipes static creds)
    let staticLoginOpened = false;
    const staticNoRefresh = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--credential-slot",
        "staging-bound",
        "--refresh-on-expiry",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "retest-static-no-refresh",
          secretStore: store,
          createLoginTransport: async () => {
            staticLoginOpened = true;
            return makeLoginTransport([], "unused");
          },
          waitForUserReady: async () => {},
          onPrompt: () => {},
          createTransport: async () => {
            const t = new FakeRetestTransport();
            t.navStatus = 403;
            return t;
          },
          now: () => "2026-12-18T11:52:00Z",
        },
      },
    );
    assert.equal(staticNoRefresh.code, 1);
    assert.equal(staticLoginOpened, false, "static-only basicAuth slot must not launch interactive SSO refresh");

    // 8c. Runtime same-origin sign-in wall on session slot with bypass header + extra allowedOrigins:
    //     refreshes once, preserves headers & allowedOrigins, and succeeds cleanly on retry
    await saveAccessToKeyring(store, "staging-sso-wall", {
      allowedOrigins: ["https://staging.example.com", "https://api.staging.example.com"],
      headers: { "x-vercel-protection-bypass": "keep-bypass-header-secret" },
      cookies: [
        {
          name: "sso_sid",
          value: "stale-wall-cookie",
          url: "https://staging.example.com/",
          expires: Math.floor(Date.parse("2026-12-18T15:00:00Z") / 1000),
        },
      ],
      session: {
        capturedAt: "2026-12-18T10:00:00Z",
        expiresAt: "2026-12-18T15:00:00Z",
        source: "interactive-login",
      },
    });
    const runtimeLifecycle: string[] = [];
    const promptsSeen: string[] = [];
    let attempt = 0;
    const runtimeRefreshRes = await runCli(
      [
        "retest",
        "verify-c1",
        "--tenant",
        tenantDir,
        "--head-sha",
        C2,
        "--credential-slot",
        "staging-sso-wall",
        "--refresh-on-expiry",
        "--expect-url",
        "/checkout",
        "--json",
      ],
      {
        cwd: dir,
        env: { USER: "alice" },
        verifyRuntime: {
          runId: "retest-refresh-runtime",
          secretStore: store,
          createLoginTransport: async () => makeLoginTransport(runtimeLifecycle, "refreshed-runtime-cookie-888"),
          waitForUserReady: async () => {},
          onPrompt: (m: string) => promptsSeen.push(m),
          createTransport: async () => {
            attempt++;
            runtimeLifecycle.push(`headless-${attempt}`);
            const t = new FakeRetestTransport();
            if (attempt === 1) {
              const orig = t.send.bind(t);
              t.send = async (method, params = {}, sessionId) => {
                if (method === "Page.navigate") {
                  // Simulate same-origin redirect to /login
                  t.pageUrl = "https://staging.example.com/login";
                  t.emit(
                    "Network.responseReceived",
                    { requestId: "req-login", frameId: "frame-1", type: "Document", response: { url: t.pageUrl, status: 200 } },
                    sessionId,
                  );
                  return { frameId: "frame-1" };
                }
                return orig(method, params, sessionId);
              };
            }
            return t;
          },
          now: () => "2026-12-18T11:55:00Z",
        },
      },
    );
    assert.equal(runtimeRefreshRes.code, 0, runtimeRefreshRes.stderr);
    assert.deepEqual(runtimeLifecycle, ["headless-1", "visible-closed", "headless-2"]);
    assert.match(promptsSeen[0] ?? "", /redirected to same-origin sign-in page/i);
    assert.equal((promptsSeen[0] ?? "").includes("Re-run `fst creds login"), false);
    const runtimeRefreshOut = JSON.parse(runtimeRefreshRes.stdout) as {
      retestOutcome: string;
      sessionRefreshed: boolean;
    };
    assert.equal(runtimeRefreshOut.retestOutcome, "fixed");
    assert.equal(runtimeRefreshOut.sessionRefreshed, true);
    // Verify pre-existing headers and extra allowedOrigins survived the refresh merge intact!
    const mergedRaw = JSON.parse((await store.get("slot:staging-sso-wall"))!) as {
      headers?: Record<string, string>;
      allowedOrigins?: string[];
      cookies?: { value: string }[];
    };
    assert.equal(mergedRaw.headers?.["x-vercel-protection-bypass"], "keep-bypass-header-secret");
    assert.deepEqual(mergedRaw.allowedOrigins, ["https://staging.example.com", "https://api.staging.example.com"]);
    assert.equal(mergedRaw.cookies?.[0]?.value, "refreshed-runtime-cookie-888");
  });
});
