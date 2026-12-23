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
          response: { url: this.pageUrl, status: 200 },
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
  });
});
