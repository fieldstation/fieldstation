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
  runDeterministicRetest,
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
});
