import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { buildLedger, type CollectedInput } from "@fieldstationsh/core";

import {
  assertPublishGate,
  buildPublishApprovalSummary,
  commentMarker,
  computeCommitStatus,
  fitStatusDescription,
  formatPublishApprovalSummary,
  GITHUB_TOKEN_HELPER_ENV_VAR,
  GITHUB_TOKEN_HELPER_SCHEMA,
  noGovernedInputs,
  PR_STATUS_CONTEXT,
  PR_STATUS_MAX_LENGTH,
  publishPrBrief,
  resolveGitHubToken,
  sha256Hex,
  upsertPrComment,
  type PublishFetch,
} from "../src/index.ts";
import { CHANGE, HEAD_SHA, LANDED_SHA, MERGE_BASE_SHA, TREE_SHA } from "./fixtures.ts";

const tmp = mkdtempSync(join(tmpdir(), "fieldstation-publish-test-"));
after(() => rmSync(tmp, { recursive: true, force: true }));

describe("human-gating and commit status computation", () => {
  test("assertPublishGate enforces human confirmation or CI workflow gate", () => {
    assert.throws(() => assertPublishGate(null), /human-gated/);
    assert.throws(() => assertPublishGate({ kind: "human", runBy: "agent", confirmed: true }), /--run-by agent/);
    assert.throws(() => assertPublishGate({ kind: "human", runBy: "person", confirmed: false }), /--confirm/);
    assert.throws(() => assertPublishGate({ kind: "ci", workflow: "" }), /workflow/);

    assert.doesNotThrow(() => assertPublishGate({ kind: "human", runBy: "person", confirmed: true }));
    assert.doesNotThrow(() => assertPublishGate({ kind: "ci", workflow: "CI" }));
  });

  test("computeCommitStatus never coerces failures or missing approvals into success", () => {
    const at = { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:00:00Z" } as const;
    const baseInput = (conclusion: "success" | "failure"): CollectedInput => ({
      change: CHANGE,
      tenant: { id: "acme", governed: noGovernedInputs },
      steps: [
        {
          kind: "collection",
          id: "run-000000000001",
          start: "2026-12-17T10:05:00Z",
          end: "2026-12-17T10:05:05Z",
          head: HEAD_SHA,
          found: [
            { type: "actor", id: "act-000000000001", account: "user", app: null },
            { type: "participant", id: "pa-author", role: "author", actor: "act-000000000001", source: "platform", detail: "PR author", at },
            { type: "commit", sha: HEAD_SHA, tree: TREE_SHA, parents: [MERGE_BASE_SHA], at: { basis: "producer-reported", time: "2026-12-17T09:50:00Z" } },
            {
              type: "evidence",
              id: "cr-1",
              kind: "check-run",
              name: "tests",
              outcome: conclusion,
              asserts: `Check concluded ${conclusion}`,
              run: { source: "actions", event: "pull_request", sha: HEAD_SHA, suite: "1" },
              producer: { identifiedBy: "platform", name: "github-actions", runner: "repo-workflow" },
              poster: null,
              locator: "https://github.com/acme/shop/runs/1",
              contentHash: sha256Hex(conclusion),
              at,
            },
          ],
          unreached: [],
        },
      ],
    });

    const failed = computeCommitStatus(buildLedger(baseInput("failure"), { sha256Hex, recordedBy: "test" }));
    assert.equal(failed.context, PR_STATUS_CONTEXT);
    assert.equal(failed.sha, HEAD_SHA);
    assert.equal(failed.state, "failure");
    assert.match(failed.description, /3333333/);

    // Passing CI with no approval is pending, never green success.
    const unapproved = computeCommitStatus(buildLedger(baseInput("success"), { sha256Hex, recordedBy: "test" }));
    assert.equal(unapproved.state, "pending");
    assert.match(unapproved.description, /Needs attention on 3333333/);

    // Status description is always capped at GitHub's 140-char limit.
    const longDesc = fitStatusDescription("x".repeat(200));
    assert.equal(longDesc.length, PR_STATUS_MAX_LENGTH);
  });

  test("computeCommitStatus throws on corrupted ledger, holds pending on pending/other checks, and covers merged PR states", () => {
    const at = { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:00:00Z" } as const;
    const baseLedger = buildLedger(
      {
        change: CHANGE,
        tenant: {
          id: "acme",
          governed: {
            ...noGovernedInputs,
            prompterSources: ["commit-trailer"],
            ciConfig: [{ id: "gha", covers: { source: "actions" }, paths: [".github/workflows/**"] }],
            roster: [
              { actor: "act-000000000001", human: "yes", ai: "no", roles: ["engineer"] },
              { actor: "act-000000000002", human: "yes", ai: "no", roles: ["maintainer"] },
            ],
          },
        },
        steps: [
          {
            kind: "collection",
            id: "run-000000000001",
            start: "2026-12-17T10:05:00Z",
            end: "2026-12-17T10:05:05Z",
            head: HEAD_SHA,
            found: [
              { type: "actor", id: "act-000000000001", account: "user", app: null },
              { type: "actor", id: "act-000000000002", account: "user", app: null },
              { type: "participant", id: "pa-author", role: "author", actor: "act-000000000001", source: "platform", detail: "PR author", at },
              { type: "participant", id: "pa-prompter", role: "prompter", actor: "act-000000000001", source: "commit-trailer", detail: "Prompter", at },
              { type: "commit", sha: HEAD_SHA, tree: TREE_SHA, parents: [MERGE_BASE_SHA], at: { basis: "producer-reported", time: "2026-12-17T09:50:00Z" } },
              {
                type: "changed-paths",
                id: "cp-1",
                revision: HEAD_SHA,
                mergeBase: MERGE_BASE_SHA,
                source: "platform-api",
                complete: true,
                paths: [{ path: "src/app.ts", previous: null }],
                at,
              },
              { type: "review", id: "rv-1", reviewer: "act-000000000002", commit: HEAD_SHA, state: "approved", dismisses: null, dismissedBy: null, at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:02:00Z" } },
              {
                type: "evidence",
                id: "cr-pending",
                kind: "check-run",
                name: "e2e",
                outcome: "other",
                asserts: "Check in progress",
                run: { source: "actions", event: "pull_request", sha: HEAD_SHA, suite: "1" },
                producer: { identifiedBy: "platform", name: "github-actions", runner: "repo-workflow" },
                poster: null,
                locator: "https://github.com/acme/shop/runs/2",
                contentHash: sha256Hex("other"),
                at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T09:55:00Z" },
              },
            ],
            unreached: [],
          },
        ],
      },
      { sha256Hex, recordedBy: "test" },
    );

    // Corrupted ledger throws rather than returning a status
    assert.throws(
      () => computeCommitStatus({ ...baseLedger, errors: [{ line: 1, seq: null, kind: "invalid-json", message: "bad" }] }),
      /read error/,
    );

    // Approved open PR with a pending/other check must stay pending, never success
    const withPendingCheck = computeCommitStatus(baseLedger);
    assert.equal(withPendingCheck.state, "pending");
    assert.match(withPendingCheck.description, /pending|incomplete/);

    // Merged PR with differs-established landed commit -> failure
    const mergedDiffers = buildLedger(
      {
        change: CHANGE,
        tenant: { id: "acme", governed: noGovernedInputs },
        steps: [
          {
            kind: "collection",
            id: "run-000000000001",
            start: "2026-12-17T10:05:00Z",
            end: "2026-12-17T10:05:05Z",
            head: HEAD_SHA,
            found: [
              { type: "actor", id: "act-000000000001", account: "user", app: null },
              { type: "participant", id: "pa-author", role: "author", actor: "act-000000000001", source: "platform", detail: "PR author", at },
              { type: "commit", sha: HEAD_SHA, tree: TREE_SHA, parents: [MERGE_BASE_SHA], at: { basis: "producer-reported", time: "2026-12-17T09:50:00Z" } },
              {
                type: "merge",
                id: "mg-12",
                by: "act-000000000001",
                method: "squash",
                headAtMerge: HEAD_SHA,
                landed: LANDED_SHA,
                relation: "differs-established",
                at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:04:00Z" },
              },
            ],
            unreached: [],
          },
        ],
      },
      { sha256Hex, recordedBy: "test" },
    );
    const mergedStatus = computeCommitStatus(mergedDiffers);
    assert.equal(mergedStatus.state, "failure");
    assert.match(mergedStatus.description, /differs from merged head/);

    // Approved open PR with a skipped check run must NOT stay locked in pending
    const withSkipped = buildLedger(
      {
        change: CHANGE,
        tenant: {
          id: "acme",
          governed: {
            ...noGovernedInputs,
            prompterSources: ["commit-trailer"],
            ciConfig: [{ id: "gha", covers: { source: "actions" }, paths: [".github/workflows/**"] }],
            roster: [
              { actor: "act-000000000001", human: "yes", ai: "no", roles: ["engineer"] },
              { actor: "act-000000000002", human: "yes", ai: "no", roles: ["maintainer"] },
            ],
          },
        },
        steps: [
          {
            kind: "collection",
            id: "run-000000000001",
            start: "2026-12-17T10:05:00Z",
            end: "2026-12-17T10:05:05Z",
            head: HEAD_SHA,
            found: [
              { type: "actor", id: "act-000000000001", account: "user", app: null },
              { type: "actor", id: "act-000000000002", account: "user", app: null },
              { type: "participant", id: "pa-author", role: "author", actor: "act-000000000001", source: "platform", detail: "PR author", at },
              { type: "participant", id: "pa-prompter", role: "prompter", actor: "act-000000000001", source: "commit-trailer", detail: "Prompter", at },
              { type: "commit", sha: HEAD_SHA, tree: TREE_SHA, parents: [MERGE_BASE_SHA], at: { basis: "producer-reported", time: "2026-12-17T09:50:00Z" } },
              {
                type: "changed-paths",
                id: "cp-1",
                revision: HEAD_SHA,
                mergeBase: MERGE_BASE_SHA,
                source: "platform-api",
                complete: true,
                paths: [{ path: "src/app.ts", previous: null }],
                at,
              },
              { type: "review", id: "rv-1", reviewer: "act-000000000002", commit: HEAD_SHA, state: "approved", dismisses: null, dismissedBy: null, at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:02:00Z" } },
              {
                type: "evidence",
                id: "cr-pass",
                kind: "check-run",
                name: "tests",
                outcome: "success",
                asserts: 'Check run "tests" by github-actions concluded success',
                run: { source: "actions", event: "pull_request", sha: HEAD_SHA, suite: "1" },
                producer: { identifiedBy: "platform", name: "github-actions", runner: "repo-workflow" },
                poster: null,
                locator: "https://github.com/acme/shop/runs/1",
                contentHash: sha256Hex("pass"),
                at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T09:55:00Z" },
              },
              {
                type: "evidence",
                id: "cr-skip",
                kind: "check-run",
                name: "docs-only",
                outcome: "other",
                asserts: 'Check run "docs-only" by github-actions concluded skipped',
                run: { source: "actions", event: "pull_request", sha: HEAD_SHA, suite: "1" },
                producer: { identifiedBy: "platform", name: "github-actions", runner: "repo-workflow" },
                poster: null,
                locator: "https://github.com/acme/shop/runs/2",
                contentHash: sha256Hex("skip"),
                at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T09:56:00Z" },
              },
            ],
            unreached: [],
          },
        ],
      },
      { sha256Hex, recordedBy: "test" },
    );
    assert.equal(computeCommitStatus(withSkipped).state, "success");

    // Merged PR with a failed check on mergedHead must report failure (never success)
    const mergedFailedCheck = buildLedger(
      {
        change: CHANGE,
        tenant: {
          id: "acme",
          governed: {
            ...noGovernedInputs,
            prompterSources: ["commit-trailer"],
            roster: [
              { actor: "act-000000000001", human: "yes", ai: "no", roles: ["engineer"] },
              { actor: "act-000000000002", human: "yes", ai: "no", roles: ["maintainer"] },
            ],
          },
        },
        steps: [
          {
            kind: "collection",
            id: "run-000000000001",
            start: "2026-12-17T10:05:00Z",
            end: "2026-12-17T10:05:05Z",
            head: HEAD_SHA,
            found: [
              { type: "actor", id: "act-000000000001", account: "user", app: null },
              { type: "actor", id: "act-000000000002", account: "user", app: null },
              { type: "participant", id: "pa-author", role: "author", actor: "act-000000000001", source: "platform", detail: "PR author", at },
              { type: "participant", id: "pa-prompter", role: "prompter", actor: "act-000000000001", source: "commit-trailer", detail: "Prompter", at },
              { type: "commit", sha: HEAD_SHA, tree: TREE_SHA, parents: [MERGE_BASE_SHA], at: { basis: "producer-reported", time: "2026-12-17T09:50:00Z" } },
              {
                type: "evidence",
                id: "cr-fail",
                kind: "check-run",
                name: "tests",
                outcome: "failure",
                asserts: 'Check run "tests" by github-actions concluded failure',
                run: { source: "actions", event: "pull_request", sha: HEAD_SHA, suite: "1" },
                producer: { identifiedBy: "platform", name: "github-actions", runner: "repo-workflow" },
                poster: null,
                locator: "https://github.com/acme/shop/runs/3",
                contentHash: sha256Hex("fail"),
                at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T09:55:00Z" },
              },
              { type: "review", id: "rv-1", reviewer: "act-000000000002", commit: HEAD_SHA, state: "approved", dismisses: null, dismissedBy: null, at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:01:00Z" } },
              {
                type: "merge",
                id: "mg-12",
                by: "act-000000000001",
                method: "squash",
                headAtMerge: HEAD_SHA,
                landed: HEAD_SHA,
                relation: "same-commit",
                at: { basis: "platform-recorded", clock: "github", time: "2026-12-17T10:04:00Z" },
              },
            ],
            unreached: [],
          },
        ],
      },
      { sha256Hex, recordedBy: "test" },
    );
    const mergedFailStatus = computeCommitStatus(mergedFailedCheck);
    assert.equal(mergedFailStatus.state, "failure");
    assert.match(mergedFailStatus.description, /checks reported failure/);
  });
});

describe("PR comment upsert and full publishPrBrief orchestration", () => {
  test("upsertPrComment creates once, updates existing marker comment on retry, and rejects secrets", async () => {
    const calls: { method: string; url: string; body?: string }[] = [];
    const comments: { id: number; body: string; html_url: string }[] = [];

    const fetchFn: PublishFetch = async (url, init) => {
      calls.push({ method: init.method, url, ...(init.body !== undefined ? { body: init.body } : {}) });
      if (init.method === "GET" && url.includes("/issues/12/comments")) {
        return { status: 200, text: async () => JSON.stringify(comments) };
      }
      if (init.method === "POST" && url.endsWith("/issues/12/comments")) {
        const parsed = JSON.parse(init.body!) as { body: string };
        const created = { id: 501, body: parsed.body, html_url: "https://github.com/acme/shop/pull/12#issuecomment-501" };
        comments.push(created);
        return { status: 201, text: async () => JSON.stringify(created) };
      }
      if (init.method === "PATCH" && url.endsWith("/issues/comments/501")) {
        const parsed = JSON.parse(init.body!) as { body: string };
        comments[0]!.body = parsed.body;
        return { status: 200, text: async () => JSON.stringify(comments[0]) };
      }
      return { status: 404, text: async () => "{}" };
    };

    const first = await upsertPrComment(CHANGE, "Brief v1", "tok", "user-101", fetchFn);
    assert.equal(first.status, "created");
    assert.ok(comments[0]!.body.includes(commentMarker("user-101")));

    const second = await upsertPrComment(CHANGE, "Brief v2", "tok", "user-101", fetchFn);
    assert.equal(second.status, "updated");
    assert.equal(second.id, "501");
    assert.ok(comments[0]!.body.includes("Brief v2"));

    await assert.rejects(
      upsertPrComment(CHANGE, "Leaked ghp_1234567890abcdefghij1234567890", "tok", "user-101", fetchFn),
      /secret or credential/,
    );
  });

  test("publishPrBrief deep-links status to PR Artifact when published, and degrades gracefully to comment URL when gh-pr-artifact is missing", async () => {
    const statusPayloads: Record<string, unknown>[] = [];
    const fetchFn: PublishFetch = async (url, init) => {
      if (init.method === "GET" && url.includes("/comments")) {
        return { status: 200, text: async () => "[]" };
      }
      if (init.method === "POST" && url.endsWith("/comments")) {
        return {
          status: 201,
          text: async () => JSON.stringify({ id: 777, html_url: "https://github.com/acme/shop/pull/12#issuecomment-777" }),
        };
      }
      if (init.method === "POST" && url.includes("/statuses/")) {
        statusPayloads.push(JSON.parse(init.body!) as Record<string, unknown>);
        return { status: 201, text: async () => "{}" };
      }
      return { status: 404, text: async () => "{}" };
    };

    // Case 1: Artifact succeeds -> status target_url points to PR Artifact
    const withArtifact = await publishPrBrief({
      change: CHANGE,
      commitSha: HEAD_SHA,
      status: { state: "pending", description: "Needs attention on 3333333" },
      briefMarkdown: "# Verification brief: acme/shop#12\n",
      gate: { kind: "human", runBy: "person", confirmed: true },
      token: "tok",
      commentKey: "user-101",
      fetchFn,
      execGh: () => ({ status: 0, stdout: "https://github.com/acme/shop/pull/12/artifacts/42\n", stderr: "" }),
    });
    assert.equal(withArtifact.artifact.status, "published");
    assert.deepEqual(withArtifact.notices, []);
    assert.equal(statusPayloads[0]!.target_url, "https://github.com/acme/shop/pull/12/artifacts/42");

    // Case 2: gh-pr-artifact missing -> skipped with clear notice, status falls back to PR comment URL
    const withoutArtifact = await publishPrBrief({
      change: CHANGE,
      commitSha: HEAD_SHA,
      status: { state: "pending", description: "Needs attention on 3333333" },
      briefMarkdown: "# Verification brief: acme/shop#12\n",
      gate: { kind: "ci", workflow: "CI" },
      token: "tok",
      commentKey: "ci",
      fetchFn,
      execGh: () => ({ status: 1, stdout: "", stderr: 'unknown command "pr-artifact" for "gh"' }),
    });
    assert.equal(withoutArtifact.artifact.status, "skipped");
    assert.equal(withoutArtifact.notices.length, 1);
    assert.match(withoutArtifact.notices[0]!, /gh-pr-artifact/);
    assert.equal(withoutArtifact.comment.status, "created");
    assert.equal(withoutArtifact.commitStatus.status, "published");
    assert.equal(statusPayloads[1]!.target_url, "https://github.com/acme/shop/pull/12#issuecomment-777");
  });

  test("upsertPrComment throws on non-2xx GET and ignores third-party spoofed marker comments", async () => {
    const failingGet: PublishFetch = async () => ({ status: 500, text: async () => "Internal Server Error" });
    await assert.rejects(upsertPrComment(CHANGE, "Brief", "tok", "user-101", failingGet), /HTTP 500/);

    const patchedIds: number[] = [];
    let createdCount = 0;
    const spoofedFetch: PublishFetch = async (url, init) => {
      if (init.method === "GET" && url.includes("/comments")) {
        return {
          status: 200,
          text: async () =>
            JSON.stringify([
              {
                id: 999,
                body: `Spoofed\n\n${commentMarker("user-101")}\n`,
                html_url: "https://github.com/acme/shop/pull/12#issuecomment-999",
                user: { id: 666, login: "attacker" },
              },
            ]),
        };
      }
      if (init.method === "PATCH") {
        patchedIds.push(999);
        return { status: 403, text: async () => "Forbidden" };
      }
      if (init.method === "POST" && url.endsWith("/comments")) {
        createdCount++;
        return {
          status: 201,
          text: async () => JSON.stringify({ id: 502, html_url: "https://github.com/acme/shop/pull/12#issuecomment-502" }),
        };
      }
      return { status: 404, text: async () => "{}" };
    };
    const res = await upsertPrComment(CHANGE, "Real brief", "tok", "user-101", spoofedFetch, { id: 101 });
    assert.equal(res.status, "created");
    assert.equal(res.id, "502");
    assert.deepEqual(patchedIds, []);
    assert.equal(createdCount, 1);
  });

  test("publishPrBrief blocks secrets in status description or markdownPath and reports partial publish URLs on failure", async () => {
    const secretFile = join(tmp, "secret-brief.md");
    writeFileSync(secretFile, "Leaked ghp_1234567890abcdefghij1234567890\n");

    await assert.rejects(
      publishPrBrief({
        change: CHANGE,
        commitSha: HEAD_SHA,
        status: { state: "pending", description: "Token ghp_1234567890abcdefghij1234567890" },
        briefMarkdown: "# Clean brief\n",
        gate: { kind: "ci", workflow: "CI" },
        token: "tok",
        skipArtifact: true,
        skipComment: true,
      }),
      /secret or credential/,
    );

    await assert.rejects(
      publishPrBrief({
        change: CHANGE,
        commitSha: HEAD_SHA,
        status: { state: "pending", description: "Clean status" },
        briefMarkdown: "# Clean brief\n",
        markdownPath: secretFile,
        gate: { kind: "ci", workflow: "CI" },
        token: "tok",
        skipComment: true,
        skipStatus: true,
      }),
      /secret or credential/,
    );

    // Partial failure: comment succeeds, status POST returns 500 -> error mentions comment URL
    const partialFetch: PublishFetch = async (url, init) => {
      if (init.method === "GET" && url.includes("/comments")) return { status: 200, text: async () => "[]" };
      if (init.method === "POST" && url.endsWith("/comments")) {
        return {
          status: 201,
          text: async () => JSON.stringify({ id: 321, html_url: "https://github.com/acme/shop/pull/12#issuecomment-321" }),
        };
      }
      if (init.method === "POST" && url.includes("/statuses/")) {
        return { status: 500, text: async () => "Server error" };
      }
      return { status: 404, text: async () => "{}" };
    };
    await assert.rejects(
      publishPrBrief({
        change: CHANGE,
        commitSha: HEAD_SHA,
        status: { state: "pending", description: "Clean status" },
        briefMarkdown: "# Clean brief\n",
        gate: { kind: "ci", workflow: "CI" },
        token: "tok",
        skipArtifact: true,
        fetchFn: partialFetch,
      }),
      /issuecomment-321/,
    );
  });

  test("buildPublishApprovalSummary and formatPublishApprovalSummary render all 3 parts cleanly", () => {
    const withRun = buildPublishApprovalSummary({
      change: CHANGE,
      commitSha: HEAD_SHA,
      status: { state: "success", description: "Verified on 3333333" },
      source: {
        runId: "verify-123",
        executorKind: "claude-code",
        model: "claude-sonnet-4-6",
        confinement: "container",
      },
      attachedCaptureCount: 2,
      extraAttachmentCount: 1,
      withheldCaptureCount: 1,
    });
    assert.equal(withRun.source.kind, "local-run");
    assert.equal(withRun.action.commitSha, HEAD_SHA);
    assert.equal(withRun.dataLeaving.totalAttachmentCount, 3);
    assert.equal(withRun.dataLeaving.withheldCaptureCount, 1);

    const rendered = formatPublishApprovalSummary(withRun);
    assert.match(rendered, /1\. Source:\s+claude-code \(model: claude-sonnet-4-6, confinement: container\) · run verify-123/);
    assert.match(rendered, new RegExp(`2\\. Action:\\s+acme/shop#12 @ ${HEAD_SHA}`));
    assert.match(rendered, /commit status \(Fieldstation = success: Verified on 3333333\)/);
    assert.match(rendered, /PR comment \(upserted\)/);
    assert.match(rendered, /Markdown PR Artifact \(verification-brief\)/);
    assert.match(rendered, /3\. Data leaving:\s+2 verified captures \+ 1 --attach file · 1 withheld capture excluded · notes\.json excluded · zero secrets \/ zero PII/);

    const ledgerOnly = buildPublishApprovalSummary({
      change: CHANGE,
      commitSha: HEAD_SHA,
      status: { state: "pending", description: "Needs attention" },
      attachedCaptureCount: 2,
      extraAttachmentCount: 1,
      skipArtifact: true,
    });
    assert.equal(ledgerOnly.source.kind, "ledger-only");
    assert.equal(ledgerOnly.dataLeaving.attachedCaptureCount, 0);
    assert.equal(ledgerOnly.dataLeaving.extraAttachmentCount, 0);
    assert.equal(ledgerOnly.dataLeaving.totalAttachmentCount, 0);
    const renderedLedgerOnly = formatPublishApprovalSummary(ledgerOnly);
    assert.match(renderedLedgerOnly, /local PR ledger \(no local verification run attached\)/);
    assert.match(renderedLedgerOnly, /0 attachments \(PR Artifact disabled\)/);
  });

  test("resolveGitHubToken supports FIELDSTATION_GITHUB_TOKEN_HELPER and fails closed without falling back", () => {
    let seenPath = "";
    let seenStdin = "";
    const jsonTok = resolveGitHubToken(
      {
        [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token",
        GITHUB_TOKEN: "ambient-should-not-be-used",
      },
      () => "gh-should-not-be-used",
      (helperPath, stdin) => {
        seenPath = helperPath;
        seenStdin = stdin;
        return `${JSON.stringify({ schema: GITHUB_TOKEN_HELPER_SCHEMA, token: "ghp_fromHelper1234567890" })}\n`;
      },
    );
    assert.equal(jsonTok, "ghp_fromHelper1234567890");
    assert.equal(seenPath, "/usr/local/bin/fst-gh-token");
    assert.deepEqual(JSON.parse(seenStdin), {
      schema: GITHUB_TOKEN_HELPER_SCHEMA,
      action: "get-github-token",
    });

    const plainTok = resolveGitHubToken(
      { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token" },
      () => "unused",
      () => "ghp_plainToken1234567890\n",
    );
    assert.equal(plainTok, "ghp_plainToken1234567890");

    // Relative path fails closed (never falls back to GITHUB_TOKEN)
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "./relative-helper", GITHUB_TOKEN: "ambient-tok" },
          () => "gh-tok",
        ),
      /must be an absolute path/,
    );

    // Helper failure fails closed without leaking stderr or falling back to ambient token
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token", GITHUB_TOKEN: "ambient-tok" },
          () => "gh-tok",
          () => {
            throw new Error("Touch ID cancelled");
          },
        ),
      /GitHub token helper fst-gh-token failed/,
    );

    // Empty stdout fails closed
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token", GITHUB_TOKEN: "ambient-tok" },
          () => "gh-tok",
          () => "   \n",
        ),
      /returned an empty token/,
    );

    // Malformed schema payload, non-matching JSON object, multi-line output, whitespace/CRLF, and ETIMEDOUT all fail closed
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token" },
          () => "gh-tok",
          () => JSON.stringify({ schema: GITHUB_TOKEN_HELPER_SCHEMA, token: "" }),
        ),
      /malformed fieldstation-token-helper\/1/,
    );
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token" },
          () => "gh-tok",
          () => JSON.stringify({ error: "denied" }),
        ),
      /malformed fieldstation-token-helper\/1/,
    );
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token" },
          () => "gh-tok",
          () => "{not-json",
        ),
      /malformed JSON/,
    );
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token" },
          () => "gh-tok",
          () => "warning: touch id\nghp_validlookingtoken1234567890",
        ),
      /whitespace or control characters/,
    );
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token" },
          () => "gh-tok",
          () => JSON.stringify({ schema: GITHUB_TOKEN_HELPER_SCHEMA, token: "ghp_abc\r\nX-Injected: 1" }),
        ),
      /whitespace or control characters/,
    );
    assert.throws(
      () =>
        resolveGitHubToken(
          { [GITHUB_TOKEN_HELPER_ENV_VAR]: "/usr/local/bin/fst-gh-token" },
          () => "gh-tok",
          () => {
            const err = new Error("timed out") as NodeJS.ErrnoException;
            err.code = "ETIMEDOUT";
            throw err;
          },
        ),
      /failed \(ETIMEDOUT\)/,
    );
  });
});
