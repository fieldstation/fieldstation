import assert from "node:assert/strict";
import { describe, test } from "node:test";

import { buildLedger, type CollectedInput } from "@fieldstation/core";

import {
  assertPublishGate,
  commentMarker,
  computeCommitStatus,
  fitStatusDescription,
  noGovernedInputs,
  PR_STATUS_CONTEXT,
  PR_STATUS_MAX_LENGTH,
  publishPrBrief,
  sha256Hex,
  upsertPrComment,
  type PublishFetch,
} from "../src/index.ts";
import { CHANGE, HEAD_SHA, MERGE_BASE_SHA, TREE_SHA } from "./fixtures.ts";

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
});
