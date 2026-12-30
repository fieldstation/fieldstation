import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  gradeEvidenceBundle,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
} from "@fieldstationsh/core";

import {
  REDACTED,
  REPLAY_MANIFEST_SCHEMA,
  SHOWN_IN_FRAME_EXPR,
  resolveRunNotes,
  runDeterministicRetest,
  startTriageServer,
  type CdpEventListener,
  type CdpTransport,
  type ReplayManifest,
} from "../src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-retest-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const C1 = "a".repeat(40);
const C2 = "b".repeat(40);

class RetestMockTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  pageUrl = "about:blank";
  navStatus = 200;
  metaSha: string = C2;
  shownText = "Checkout total $0.00";
  clickOk = true;
  visibleSelectors = new Set<string>(["#receipt-ready"]);
  invalidSelectors = new Set<string>();
  pngBase64 = Buffer.from("retest-png-bytes").toString("base64");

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
    if (method === "Page.captureScreenshot") return { data: this.pngBase64 };
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression ?? "");
      if (expr === SHOWN_IN_FRAME_EXPR) return { result: { value: this.shownText } };
      if (expr.includes("querySelectorAll('meta')")) {
        return { result: { value: { url: this.pageUrl, contents: [this.metaSha] } } };
      }
      if (expr.includes("localStorage") && expr.includes("sessionStorage")) {
        return { result: { value: [] } };
      }
      if (expr.includes("el.click()")) return { result: { value: this.clickOk } };
      if (expr.includes("el.focus()")) return { result: { value: { ok: true, isPassword: false } } };
      if (expr.includes("document.querySelectorAll(") && expr.includes("getClientRects")) {
        const m = /document\.querySelectorAll\(("(?:[^"\\]|\\.)*")\)/.exec(expr);
        const sel = m ? (JSON.parse(m[1]!) as string) : "";
        if (this.invalidSelectors.has(sel)) {
          return { result: { value: { valid: false, visible: false } } };
        }
        return { result: { value: { valid: true, visible: this.visibleSelectors.has(sel) } } };
      }
      return {
        result: {
          value: { title: "Checkout", url: this.pageUrl, text: this.shownText, interactive: [] },
        },
      };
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

function samplePriorBundle(): VerificationEvidenceBundle {
  const pngHash = sha256("old-png");
  return sealEvidenceBundle(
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
        id: "verify-prior-1",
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
      risk_and_scope: { depth: "deep", tier: "high", matched_areas: [{ name: "Checkout", risk: "high" }], skipped_reason: null },
      checks: [
        {
          id: "chk-1",
          text_hash: sha256("Coupon clamps at zero"),
          source: "ticket",
          outcome: "failed",
          basis: "seen",
          evidence_hashes: [pngHash],
        },
      ],
      limits: [],
      findings: [
        {
          id: "fnd-1",
          title_hash: sha256("Negative cart total"),
          check_id: "chk-1",
          basis: "seen",
          withdrawn_by_agent: false,
          evidence_hashes: [pngHash],
          retests: [],
          human_decision: {
            validity: "confirmed",
            dismissal_reason: null,
            severity: "high",
            plan: "fix",
            decided_by_actor: "act-reviewer",
            decided_at: "2026-12-18T10:01:00Z",
          },
        },
      ],
      human_post: null,
    },
    sha256,
    true,
  );
}

function sampleReplay(): ReplayManifest {
  return {
    schema: REPLAY_MANIFEST_SCHEMA,
    run_id: "verify-prior-1",
    redaction_enforced: true,
    frames: [
      { seq: 1, at: "2026-12-18T09:58:01Z", action: "navigate", url: "https://staging.example.com/checkout", target: null, detail: "status=200", build_sha: C1, build_state: "known", capture_sha256: null, withheld_reason: null },
      { seq: 2, at: "2026-12-18T09:58:02Z", action: "type", url: "https://staging.example.com/checkout", target: "#coupon", detail: "SAVE100", build_sha: C1, build_state: "known", capture_sha256: null, withheld_reason: null },
      { seq: 3, at: "2026-12-18T09:58:03Z", action: "click", url: "https://staging.example.com/checkout", target: "#apply", detail: null, build_sha: C1, build_state: "known", capture_sha256: null, withheld_reason: null },
      { seq: 4, at: "2026-12-18T09:58:04Z", action: "screenshot", url: "https://staging.example.com/checkout", target: null, detail: "after-coupon", build_sha: C1, build_state: "known", capture_sha256: sha256("old-png"), withheld_reason: null },
    ],
  };
}

describe("0-token deterministic retest runner (retest.ts)", () => {
  test("demotes open-finding replay without assertions (no-assertions), passes with matching assertions, and fails on unmet assertions", async () => {
    const transport = new RetestMockTransport();
    transport.metaSha = C2;

    // 1. Without assertions on a run with an open finding -> honestly demoted to inconclusive (no-assertions)
    const noAssert = await runDeterministicRetest({
      newRunId: "retest-no-assert",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport,
      expectedHeadSha: C2,
      capturesDir: join(dir, "captures-no-assert"),
      actorId: "act-123456789abc",
      now: () => "2026-12-18T11:00:00Z",
    });
    assert.equal(noAssert.retestOutcome, "inconclusive");
    assert.equal(noAssert.demotion, "no-assertions");
    assert.equal(noAssert.bundle.run.change_verified, null);
    assert.ok(noAssert.bundle.limits.some((l) => l.id === "lim-retest-no-assertions"));
    assert.equal(gradeEvidenceBundle(noAssert.bundle, C2).claim, "blocked-or-not-assessed");
    assert.deepEqual(validateEvidenceBundle(noAssert.bundle, sha256), []);

    // 2. With passing expectText & forbidText assertions on new build C2 -> fixed
    const res = await runDeterministicRetest({
      newRunId: "retest-001",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: new RetestMockTransport(),
      expectedHeadSha: C2,
      capturesDir: join(dir, "captures-ok"),
      actorId: "act-123456789abc",
      expectText: ["Checkout total $0.00"],
      forbidText: ["-$10.00"],
      now: () => "2026-12-18T11:00:00Z",
    });

    assert.equal(res.retestOutcome, "fixed");
    assert.equal(res.demotion, null);
    assert.equal(res.bundle.run.kind, "retest");
    assert.equal(res.bundle.run.follows, "verify-prior-1");
    assert.equal(res.bundle.execution.executor_kind, "deterministic-retest");
    assert.equal(res.bundle.execution.model, null);
    assert.equal(res.bundle.run.change_verified, true);
    assert.equal(res.bundle.findings[0]!.retests[0]!.outcome, "fixed");
    assert.equal(res.bundle.findings[0]!.retests[0]!.checked_sha, C2);
    assert.equal(res.bundle.findings[0]!.human_decision, null);
    assert.deepEqual(validateEvidenceBundle(res.bundle, sha256), []);
    assert.equal(gradeEvidenceBundle(res.bundle, C2).claim, "reported-pass");

    // 3. With unmet assertion on C2 (bug still present despite new build SHA) -> still-reproduces
    const brokenTransport = new RetestMockTransport();
    brokenTransport.metaSha = C2;
    brokenTransport.shownText = "Checkout total -$10.00";
    const stillBroken = await runDeterministicRetest({
      newRunId: "retest-still-broken",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: brokenTransport,
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      expectText: ["Checkout total $0.00"],
      forbidText: ["-$10.00"],
      now: () => "2026-12-18T11:00:30Z",
    });
    assert.equal(stillBroken.retestOutcome, "still-reproduces");
    assert.equal(stillBroken.demotion, null);
    assert.equal(stillBroken.bundle.run.change_verified, false);
    assert.equal(gradeEvidenceBundle(stillBroken.bundle, C2).claim, "reported-failure");
    assert.deepEqual(validateEvidenceBundle(stillBroken.bundle, sha256), []);
  });

  test("demotes fixed -> inconclusive when retesting the exact same broken build SHA", async () => {
    const transport = new RetestMockTransport();
    transport.metaSha = C1;
    const res = await runDeterministicRetest({
      newRunId: "retest-same-build",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport,
      expectedHeadSha: C1,
      actorId: "act-123456789abc",
      now: () => "2026-12-18T11:01:00Z",
    });

    assert.equal(res.retestOutcome, "inconclusive");
    assert.equal(res.demotion, "same-build");
    assert.equal(res.bundle.run.change_verified, null);
    assert.ok(res.bundle.limits.some((l) => l.id === "lim-retest-same-build"));
    assert.deepEqual(validateEvidenceBundle(res.bundle, sha256), []);
    assert.equal(gradeEvidenceBundle(res.bundle, C1).claim, "blocked-or-not-assessed");
  });

  test("fails closed on redacted password type steps and reports failure on broken step", async () => {
    const redactedReplay: ReplayManifest = {
      ...sampleReplay(),
      frames: [
        sampleReplay().frames[0]!,
        {
          ...sampleReplay().frames[1]!,
          target: "#password",
          detail: REDACTED,
        },
      ],
    };
    const blocked = await runDeterministicRetest({
      newRunId: "retest-redacted",
      priorBundle: samplePriorBundle(),
      priorReplay: redactedReplay,
      transport: new RetestMockTransport(),
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      now: () => "2026-12-18T11:02:00Z",
    });
    assert.equal(blocked.retestOutcome, "inconclusive");
    assert.equal(blocked.steps[1]!.status, "blocked");
    assert.equal(blocked.bundle.run.change_verified, null);
    assert.deepEqual(validateEvidenceBundle(blocked.bundle, sha256), []);

    // Missing selector -> still-reproduces
    const failTransport = new RetestMockTransport();
    failTransport.clickOk = false;
    const failed = await runDeterministicRetest({
      newRunId: "retest-fail",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: failTransport,
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      now: () => "2026-12-18T11:03:00Z",
    });
    assert.equal(failed.retestOutcome, "still-reproduces");
    assert.equal(failed.bundle.run.change_verified, false);
    assert.equal(gradeEvidenceBundle(failed.bundle, C2).claim, "reported-failure");
    assert.deepEqual(validateEvidenceBundle(failed.bundle, sha256), []);
  });

  test("demotes unserved PR head and all-withheld captures, and rejects mismatched replay run_id", async () => {
    const C3 = "c".repeat(40);
    // 1. Serving C2 when expectedHeadSha is C3 (pr_head_served: false) demotes fixed -> inconclusive (unserved-head)
    const staleTransport = new RetestMockTransport();
    staleTransport.metaSha = C2;
    const unserved = await runDeterministicRetest({
      newRunId: "retest-unserved",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: staleTransport,
      expectedHeadSha: C3,
      actorId: "act-123456789abc",
      now: () => "2026-12-18T11:04:00Z",
    });
    assert.equal(unserved.retestOutcome, "inconclusive");
    assert.equal(unserved.demotion, "unserved-head");
    assert.equal(unserved.bundle.run.change_verified, null);
    assert.equal(unserved.bundle.checks[0]!.outcome, "blocked");
    assert.equal(unserved.bundle.findings[0]!.retests[0]!.outcome, "inconclusive");
    assert.deepEqual(validateEvidenceBundle(unserved.bundle, sha256), []);

    // 2. All screenshots withheld -> demotes fixed -> inconclusive (no-evidence), no duplicate fallback capture
    const secretTransport = new RetestMockTransport();
    secretTransport.metaSha = C2;
    secretTransport.shownText = "Leaked ghp_1234567890abcdef1234567890abcdef1234";
    const withheldRes = await runDeterministicRetest({
      newRunId: "retest-all-withheld",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: secretTransport,
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      now: () => "2026-12-18T11:05:00Z",
    });
    assert.equal(withheldRes.retestOutcome, "inconclusive");
    assert.equal(withheldRes.demotion, "no-evidence");
    assert.equal(withheldRes.captureCount, 1, "must not take duplicate fallback screenshot when a screenshot step already ran");
    assert.equal(withheldRes.withheldCaptureCount, 1);
    assert.equal(withheldRes.bundle.findings[0]!.retests[0]!.outcome, "inconclusive");
    assert.deepEqual(validateEvidenceBundle(withheldRes.bundle, sha256), []);

    // 3. Swapped replay.json with mismatched run_id is rejected
    await assert.rejects(
      () =>
        runDeterministicRetest({
          newRunId: "retest-wrong-id",
          priorBundle: samplePriorBundle(),
          priorReplay: { ...sampleReplay(), run_id: "other-run" },
          transport: new RetestMockTransport(),
          expectedHeadSha: C2,
          actorId: "act-123456789abc",
        }),
      /does not match prior bundle run\.id/,
    );
  });

  test("evaluates selector, URL segment-boundary, and HTTP status assertions via core and surfaces them in notes & triage (#41)", async () => {
    // 1. Passing selector + forbidSelector + expectUrl + expectStatus on C2 -> fixed + verified chk-assert-* notes
    const okTransport = new RetestMockTransport();
    okTransport.metaSha = C2;
    okTransport.visibleSelectors = new Set(["#receipt-ready"]);
    const okRes = await runDeterministicRetest({
      newRunId: "retest-rich-ok",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: okTransport,
      expectedHeadSha: C2,
      capturesDir: join(dir, "captures-rich-ok"),
      actorId: "act-123456789abc",
      expectSelector: ["#receipt-ready"],
      forbidSelector: [".error-banner"],
      expectUrl: ["/checkout", "https://staging.example.com/checkout"],
      expectStatus: [200],
      now: () => "2026-12-18T11:10:00Z",
    });
    assert.equal(okRes.retestOutcome, "fixed");
    assert.equal(okRes.demotion, null);
    assert.equal(okRes.assertions.total, 5);
    assert.equal(okRes.assertions.passed, 5);
    assert.equal(okRes.assertions.failed, 0);
    assert.deepEqual(validateEvidenceBundle(okRes.bundle, sha256), []);
    const resolvedOk = resolveRunNotes(okRes.bundle, okRes.notes);
    assert.equal(resolvedOk.checks.get("chk-assert-1")?.status, "verified");
    assert.equal(resolvedOk.checks.get("chk-assert-5")?.status, "verified");

    // 2. Failing forbidden selector & segment-boundary URL mismatch -> still-reproduces + rendered in triage HTML
    const failTransport = new RetestMockTransport();
    failTransport.metaSha = C2;
    failTransport.visibleSelectors = new Set([".error-banner"]);
    const failRes = await runDeterministicRetest({
      newRunId: "retest-rich-fail",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: failTransport,
      expectedHeadSha: C2,
      capturesDir: join(dir, "captures-rich-fail"),
      actorId: "act-123456789abc",
      expectSelector: ["#receipt-ready"],
      forbidSelector: [".error-banner"],
      expectUrl: ["/check"], // must NOT match /checkout (segment boundary)
      expectStatus: [201],
      now: () => "2026-12-18T11:11:00Z",
    });
    assert.equal(failRes.retestOutcome, "still-reproduces");
    assert.equal(failRes.assertions.total, 4);
    assert.equal(failRes.assertions.passed, 0);
    assert.equal(failRes.assertions.failed, 4);
    assert.deepEqual(validateEvidenceBundle(failRes.bundle, sha256), []);

    // Verify fst triage renders the Deterministic Assertions section with verified pass/fail notes
    const triageRunDir = join(dir, "triage-rich-run");
    const { mkdirSync, writeFileSync } = await import("node:fs");
    mkdirSync(join(triageRunDir, "captures"), { recursive: true });
    const triageBundlePath = join(triageRunDir, "bundle.json");
    writeFileSync(triageBundlePath, JSON.stringify(failRes.bundle));
    writeFileSync(join(triageRunDir, "replay.json"), JSON.stringify(failRes.replay));
    writeFileSync(join(triageRunDir, "notes.json"), JSON.stringify(failRes.notes));
    const triage = await startTriageServer({
      runDir: triageRunDir,
      bundlePath: triageBundlePath,
      bundle: failRes.bundle,
      replay: failRes.replay,
      notes: failRes.notes,
      captures: [],
      actorId: "act-123456789abc",
    });
    try {
      const resp = await fetch(triage.url);
      assert.equal(resp.status, 200);
      const html = await resp.text();
      assert.match(html, /Deterministic Assertions \(0\/4 passed\)/);
      assert.match(html, /class="limits-list"/);
      assert.match(html, /class="pill danger">FAIL</);
      assert.match(html, /Assertion expect-selector: #receipt-ready/);
      assert.match(html, /expected HTTP 201, got HTTP 200/);
    } finally {
      await triage.close();
    }

    // 3a. Multi-step replay (200 page proves C2 build SHA, then 403 route asserts expected authz denial) -> fixed
    let navCount = 0;
    const multiNavTransport = new RetestMockTransport();
    multiNavTransport.metaSha = C2;
    const origMultiSend = multiNavTransport.send.bind(multiNavTransport);
    multiNavTransport.send = async (method, params = {}, sessionId) => {
      if (method === "Page.navigate") {
        navCount++;
        multiNavTransport.navStatus = navCount === 1 ? 200 : 403;
      }
      return origMultiSend(method, params, sessionId);
    };
    const authzMultiRes = await runDeterministicRetest({
      newRunId: "retest-expect-403-multi",
      priorBundle: samplePriorBundle(),
      priorReplay: {
        ...sampleReplay(),
        frames: [
          sampleReplay().frames[0]!,
          {
            ...sampleReplay().frames[0]!,
            seq: 2,
            url: "https://staging.example.com/admin",
          },
          { ...sampleReplay().frames[3]!, seq: 3 },
        ],
      },
      transport: multiNavTransport,
      access: { headers: { "x-auth": "secret-token-value" } },
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      expectStatus: [403],
      now: () => "2026-12-18T11:12:00Z",
    });
    assert.equal(authzMultiRes.retestOutcome, "fixed");
    assert.equal(authzMultiRes.sessionRejected, false);
    assert.equal(authzMultiRes.assertions.passed, 1);

    // 3b. Single-step 403 replay cannot prove build SHA (build.ts enforces 2xx) -> honestly demotes to unverified-build
    const status403Transport = new RetestMockTransport();
    status403Transport.metaSha = C2;
    status403Transport.navStatus = 403;
    const authzSingleRes = await runDeterministicRetest({
      newRunId: "retest-expect-403-single",
      priorBundle: samplePriorBundle(),
      priorReplay: {
        ...sampleReplay(),
        frames: [sampleReplay().frames[0]!, sampleReplay().frames[3]!],
      },
      transport: status403Transport,
      access: { headers: { "x-auth": "secret-token-value" } },
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      expectStatus: [403],
      now: () => "2026-12-18T11:12:15Z",
    });
    assert.equal(authzSingleRes.retestOutcome, "inconclusive");
    assert.equal(authzSingleRes.demotion, "unverified-build");
    assert.equal(authzSingleRes.sessionRejected, false);
    assert.equal(authzSingleRes.assertions.passed, 1);

    // 4. Navigation HTTP 500 with --expect-status 200 still surfaces the failed chk-assert-* diagnostic
    const status500Transport = new RetestMockTransport();
    status500Transport.metaSha = C2;
    status500Transport.navStatus = 500;
    const status500Res = await runDeterministicRetest({
      newRunId: "retest-status-500",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: status500Transport,
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      expectStatus: [200],
      now: () => "2026-12-18T11:12:30Z",
    });
    assert.equal(status500Res.retestOutcome, "still-reproduces");
    assert.equal(status500Res.assertions.total, 1);
    assert.equal(status500Res.assertions.failed, 1);
    assert.match(status500Res.assertions.results[0]!.reason, /expected HTTP 200, got HTTP 500/);
    assert.ok(status500Res.bundle.checks.some((c) => c.id === "chk-assert-1" && c.outcome === "failed"));

    // 5. Off-origin drift after interaction fails closed and cannot falsely pass path-only --expect-url
    const driftTransport = new RetestMockTransport();
    driftTransport.metaSha = C2;
    const origDriftSend = driftTransport.send.bind(driftTransport);
    driftTransport.send = async (method, params = {}, sessionId) => {
      if (method === "Runtime.evaluate" && String(params.expression ?? "").includes("el.click()")) {
        driftTransport.pageUrl = "https://evil.example.com/complete?secret_leak=do_not_show";
        return { result: { value: true } };
      }
      return origDriftSend(method, params, sessionId);
    };
    const driftRes = await runDeterministicRetest({
      newRunId: "retest-off-origin-drift",
      priorBundle: samplePriorBundle(),
      priorReplay: {
        ...sampleReplay(),
        frames: [
          sampleReplay().frames[0]!,
          sampleReplay().frames[3]!, // screenshot while on staging
          sampleReplay().frames[2]!, // click causes off-origin drift
        ],
      },
      transport: driftTransport,
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      expectUrl: ["/complete"],
      now: () => "2026-12-18T11:12:45Z",
    });
    assert.equal(driftRes.retestOutcome, "inconclusive");
    assert.ok(driftRes.bundle.limits.some((l) => l.id === "lim-retest-off-origin"));
    assert.equal(JSON.stringify(driftRes.notes).includes("secret_leak"), false);

    // 6. Attribute selector [...] is blocked by credential-blind DOM fence (fails closed as blocked/inconclusive)
    const fencedRes = await runDeterministicRetest({
      newRunId: "retest-fenced-sel",
      priorBundle: samplePriorBundle(),
      priorReplay: sampleReplay(),
      transport: new RetestMockTransport(),
      expectedHeadSha: C2,
      actorId: "act-123456789abc",
      expectSelector: ['input[value^="tok"]'],
      now: () => "2026-12-18T11:13:00Z",
    });
    assert.equal(fencedRes.retestOutcome, "inconclusive");
    assert.ok(fencedRes.bundle.limits.some((l) => l.id === "lim-retest-assertions"));
  });
});
