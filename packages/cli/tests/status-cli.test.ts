import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  apiRoot,
  noGovernedInputs,
  openTenant,
  tokenUser,
  type Fetch,
  type GitHubResponse,
} from "@fieldstationsh/github";

import { AGENT_STATUS_SCHEMA, runCli, type StatusJsonOutput } from "../src/main.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-status-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const BASE_SHA = "1111111111111111111111111111111111111111";
const MERGE_BASE_SHA = "2222222222222222222222222222222222222222";
const HEAD_SHA_1 = "3333333333333333333333333333333333333333";
const HEAD_SHA_2 = "4444444444444444444444444444444444444444";
const LANDED_SHA = "5555555555555555555555555555555555555555";
const TREE_SHA = "6666666666666666666666666666666666666666";

const AUTHOR = { id: 101, login: "alice-dev", type: "User" };
const REVIEWER = { id: 202, login: "bob-reviewer", type: "User" };

function makePrRuntime(options: {
  readonly repo: string;
  readonly prNumber: number;
  readonly now: string;
  readonly cwd: string;
  readonly seed: number;
  readonly headSha?: string;
  readonly merged?: boolean;
  readonly checkConclusion?: "success" | "failure";
  readonly staleApprovalSha?: string;
}) {
  const headSha = options.headSha ?? HEAD_SHA_1;
  const merged = options.merged ?? false;
  const conclusion = options.checkConclusion ?? "success";
  const root = `GET /repos/acme/${options.repo}`;
  const page1 = (p: string) => `${root}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

  const map = new Map<string, GitHubResponse>([
    [tokenUser, { status: 200, body: REVIEWER }],
    [`GET /users/${AUTHOR.login}`, { status: 200, body: AUTHOR }],
    [`GET /users/${REVIEWER.login}`, { status: 200, body: REVIEWER }],
    [
      `${root}/pulls/${options.prNumber}`,
      {
        status: 200,
        body: {
          number: options.prNumber,
          state: merged ? "closed" : "open",
          merged,
          merge_commit_sha: merged ? LANDED_SHA : null,
          merged_at: merged ? "2026-12-20T09:45:00Z" : null,
          merged_by: merged ? REVIEWER : null,
          created_at: "2026-12-20T09:00:00Z",
          user: AUTHOR,
          head: { sha: headSha },
          base: { sha: BASE_SHA },
          commits: 1,
          changed_files: 1,
          body: "Update checkout flow",
        },
      },
    ],
    [
      page1(`pulls/${options.prNumber}/reviews`),
      {
        status: 200,
        body: [
          {
            id: 7000 + options.prNumber,
            user: REVIEWER,
            state: "APPROVED",
            commit_id: options.staleApprovalSha ?? headSha,
            submitted_at: "2026-12-20T09:30:00Z",
          },
        ],
      },
    ],
    [
      page1(`pulls/${options.prNumber}/commits`),
      {
        status: 200,
        body: [
          ...(options.staleApprovalSha !== undefined
            ? [
                {
                  sha: options.staleApprovalSha,
                  commit: {
                    message: "Initial checkout commit",
                    committer: { date: "2026-12-20T09:05:00Z" },
                    tree: { sha: TREE_SHA },
                    verification: { verified: true, reason: "valid" },
                  },
                  parents: [{ sha: MERGE_BASE_SHA }],
                },
              ]
            : []),
          {
            sha: headSha,
            commit: {
              message: "Update checkout flow",
              committer: { date: "2026-12-20T09:10:00Z" },
              tree: { sha: TREE_SHA },
              verification: { verified: true, reason: "valid" },
            },
            parents: [{ sha: options.staleApprovalSha ?? MERGE_BASE_SHA }],
          },
        ],
      },
    ],
    [
      page1(`pulls/${options.prNumber}/files`),
      { status: 200, body: [{ filename: "src/checkout/totals.ts", previous_filename: null }] },
    ],
    [
      `${root}/compare/${BASE_SHA}...${headSha}?per_page=1`,
      { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } },
    ],
    [
      page1(`commits/${headSha}/check-runs?filter=all`),
      {
        status: 200,
        body: {
          check_runs: [
            {
              id: 5000 + options.prNumber,
              name: "ci/unit",
              head_sha: headSha,
              status: "completed",
              conclusion,
              completed_at: "2026-12-20T09:20:00Z",
              html_url: `https://github.com/acme/${options.repo}/actions/runs/8001/job/${5000 + options.prNumber}`,
              app: { slug: "github-actions" },
              check_suite: { id: 9001 },
            },
          ],
        },
      },
    ],
    [`${root}/actions/runs?check_suite_id=9001`, { status: 200, body: { workflow_runs: [{ event: "pull_request" }] } }],
    [page1(`commits/${headSha}/statuses`), { status: 200, body: [] }],
    [
      `${root}/commits/${headSha}`,
      {
        status: 200,
        body: {
          sha: headSha,
          commit: {
            committer: { date: "2026-12-20T09:10:00Z" },
            tree: { sha: TREE_SHA },
            verification: { verified: true, reason: "valid" },
          },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: "src/checkout/totals.ts" }],
        },
      },
    ],
    [
      `${root}/commits/${MERGE_BASE_SHA}`,
      {
        status: 200,
        body: {
          sha: MERGE_BASE_SHA,
          commit: { committer: { date: "2026-12-19T09:00:00Z" }, tree: { sha: TREE_SHA } },
          parents: [],
          files: [],
        },
      },
    ],
  ]);

  if (options.staleApprovalSha !== undefined) {
    map.set(`${root}/commits/${options.staleApprovalSha}`, {
      status: 200,
      body: {
        sha: options.staleApprovalSha,
        commit: {
          committer: { date: "2026-12-20T09:05:00Z" },
          tree: { sha: TREE_SHA },
          verification: { verified: true, reason: "valid" },
        },
        parents: [{ sha: MERGE_BASE_SHA }],
        files: [{ filename: "src/checkout/totals.ts" }],
      },
    });
  }

  if (merged) {
    map.set(`${root}/commits/${LANDED_SHA}`, {
      status: 200,
      body: {
        sha: LANDED_SHA,
        commit: {
          committer: { date: "2026-12-20T09:45:00Z" },
          tree: { sha: TREE_SHA },
          verification: { verified: true, reason: "valid" },
        },
        parents: [{ sha: BASE_SHA }, { sha: headSha }],
        files: [{ filename: "src/checkout/totals.ts" }],
      },
    });
    map.set(page1(`commits/${LANDED_SHA}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } });
    map.set(page1(`commits/${LANDED_SHA}/statuses`), { status: 200, body: [] });
    const diff = [
      "diff --git a/src/checkout/totals.ts b/src/checkout/totals.ts",
      "index 1111111..2222222 100644",
      "--- a/src/checkout/totals.ts",
      "+++ b/src/checkout/totals.ts",
      "@@ -1 +1 @@",
      "-export const total = 0;",
      "+export const total = 100;",
      "",
    ].join("\n");
    map.set(`${root}/compare/${MERGE_BASE_SHA}...${headSha}`, { status: 200, body: diff });
    map.set(`${root}/compare/${BASE_SHA}...${LANDED_SHA}`, { status: 200, body: diff });
  }

  let n = options.seed;
  const fetchFn: Fetch = async (url) => {
    const key = `GET ${url.replace(apiRoot, "")}`;
    const r = map.get(key) ?? { status: 404, body: { message: "Not Found" } };
    return {
      status: r.status ?? 500,
      headers: { get: () => null },
      text: async () => (typeof r.body === "string" ? r.body : JSON.stringify(r.body)),
    };
  };
  return {
    cwd: options.cwd,
    env: { GITHUB_TOKEN: "test-token" },
    resolveToken: () => "test-token",
    collectDeps: {
      now: () => options.now,
      random: () => (++n).toString(16).padStart(12, "0"),
      fetchFn,
    },
  };
}

describe("fst status: repo-wide 3-tier ledger overview (#51)", () => {
  test("handles empty tenant directory gracefully and rejects invalid CLI flags", async () => {
    const emptyTenant = join(dir, "empty-tenant");
    openTenant(emptyTenant, "acme");

    const res = await runCli(["status", "--tenant", emptyTenant, "--json"], { cwd: dir, env: {} });
    assert.equal(res.code, 0, res.stderr);
    const parsed = JSON.parse(res.stdout) as StatusJsonOutput;
    assert.equal(parsed.schema, AGENT_STATUS_SCHEMA);
    assert.equal(parsed.tenantId, "acme");
    assert.equal(parsed.summary.total, 0);
    assert.deepEqual(parsed.prs, []);

    const human = await runCli(["status", "--tenant", emptyTenant], { cwd: dir, env: {} });
    assert.equal(human.code, 0);
    assert.match(human.stdout, /No PR ledgers tracked/);

    // Invalid flag combinations fail closed with exit code 2
    assert.equal((await runCli(["status", "--json", "--full"], { cwd: dir, env: {} })).code, 2);
    assert.equal((await runCli(["status", "--state", "closed"], { cwd: dir, env: {} })).code, 2);
    assert.equal((await runCli(["status", "--repo", "not-a-repo"], { cwd: dir, env: {} })).code, 2);
    // Missing tenant.json fails closed with exit code 1
    assert.equal((await runCli(["status", "--tenant", join(dir, "missing-tenant")], { cwd: dir, env: {} })).code, 1);
  });

  test("summarizes open, merged, stale, failing, and corrupted ledgers across 3 tiers with zero PII", async () => {
    const repoDir = join(dir, "repo");
    const tenantDir = join(dir, "tenant");
    mkdirSync(repoDir, { recursive: true });

    const configPath = join(repoDir, ".fieldstation.json");
    writeFileSync(
      configPath,
      JSON.stringify(
        {
          version: "1",
          policies: [
            {
              id: "checkout-policy",
              version: "1",
              risk: "high",
              paths: ["src/checkout/**"],
              depth: "deep",
              text: "Checkout changes require verification.",
              guidance: "Verify totals.",
            },
          ],
        },
        null,
        2,
      ),
    );
    const governedPath = join(dir, "governed.json");
    writeFileSync(governedPath, JSON.stringify(noGovernedInputs, null, 2));

    // 1. acme/shop#1: open, current, CI passed
    assert.equal(
      (
        await runCli(
          ["collect", "acme/shop#1", "--tenant", tenantDir, "--tenant-id", "acme", "--config", configPath, "--governed", governedPath, "--json"],
          makePrRuntime({ repo: "shop", prNumber: 1, now: "2026-12-20T10:00:00Z", cwd: repoDir, seed: 10 }),
        )
      ).code,
      0,
    );

    // 2. acme/shop#2: open, stale approval (approved HEAD_SHA_1, head is now HEAD_SHA_2), CI failed
    assert.equal(
      (
        await runCli(
          ["collect", "acme/shop#2", "--tenant", tenantDir, "--config", configPath, "--governed", governedPath, "--json"],
          makePrRuntime({
            repo: "shop",
            prNumber: 2,
            now: "2026-12-20T10:05:00Z",
            cwd: repoDir,
            seed: 30,
            headSha: HEAD_SHA_2,
            staleApprovalSha: HEAD_SHA_1,
            checkConclusion: "failure",
          }),
        )
      ).code,
      0,
    );

    // 3. acme/api#3: merged, current, CI passed
    assert.equal(
      (
        await runCli(
          ["collect", "acme/api#3", "--tenant", tenantDir, "--config", configPath, "--governed", governedPath, "--json"],
          makePrRuntime({
            repo: "api",
            prNumber: 3,
            now: "2026-12-20T10:10:00Z",
            cwd: repoDir,
            seed: 50,
            merged: true,
          }),
        )
      ).code,
      0,
    );

    // 4. acme/api#4: corrupted ledger JSONL (must report honestly as `error`, exportReady: false)
    const corruptLedgerPath = join(tenantDir, "ledgers", "github.com", "acme", "api", "4.jsonl");
    mkdirSync(join(tenantDir, "ledgers", "github.com", "acme", "api"), { recursive: true });
    writeFileSync(corruptLedgerPath, "{not-valid-ledger-json\n", "utf8");

    // --json tier across all repos
    const jsonRes = await runCli(["status", "--tenant", tenantDir, "--json"], { cwd: repoDir, env: {} });
    assert.equal(jsonRes.code, 0, jsonRes.stderr);
    const data = JSON.parse(jsonRes.stdout) as StatusJsonOutput;
    assert.equal(data.schema, AGENT_STATUS_SCHEMA);
    assert.equal(data.summary.total, 4);
    assert.equal(data.summary.open, 2);
    assert.equal(data.summary.merged, 1);
    assert.equal(data.summary.errors, 1);
    assert.equal(data.summary.current, 2);
    assert.equal(data.summary.stale, 1);
    assert.equal(data.summary.unknownFreshness, 1);
    assert.equal(data.summary.ciAllPassed, 2);
    assert.equal(data.summary.ciFailed, 1);
    assert.equal(data.summary.exportReady, 3);
    assert.deepEqual(
      data.prs.map((p) => p.pr),
      ["acme/api#3", "acme/api#4", "acme/shop#1", "acme/shop#2"],
    );

    const pr2 = data.prs.find((p) => p.pr === "acme/shop#2")!;
    assert.equal(pr2.freshness, "stale");
    assert.equal(pr2.ci.failed, 1);

    const pr4 = data.prs.find((p) => p.pr === "acme/api#4")!;
    assert.equal(pr4.state, "error");
    assert.equal(pr4.exportReady, false);
    assert.ok(pr4.problems.length > 0);

    // Filter by `--repo acme/shop` and `--state merged`
    const shopRes = await runCli(["status", "--tenant", tenantDir, "--repo", "acme/shop", "--json"], {
      cwd: repoDir,
      env: {},
    });
    assert.equal(shopRes.code, 0);
    const shopData = JSON.parse(shopRes.stdout) as StatusJsonOutput;
    assert.deepEqual(
      shopData.prs.map((p) => p.pr),
      ["acme/shop#1", "acme/shop#2"],
    );

    const mergedRes = await runCli(["status", "--tenant", tenantDir, "--state", "merged", "--json"], {
      cwd: repoDir,
      env: {},
    });
    assert.equal(mergedRes.code, 0);
    const mergedData = JSON.parse(mergedRes.stdout) as StatusJsonOutput;
    assert.deepEqual(
      mergedData.prs.map((p) => p.pr),
      ["acme/api#3"],
    );

    // Human default & --full tiers: zero PII (no raw logins, emails, or bare @-mentions)
    const humanRes = await runCli(["status", "--tenant", tenantDir], { cwd: repoDir, env: {} });
    assert.equal(humanRes.code, 0);
    assert.match(humanRes.stdout, /# Fieldstation Status/);
    assert.match(humanRes.stdout, /`acme\/shop#2` \| open \| `4444444` \| stale/);
    assert.equal(humanRes.stdout.includes(AUTHOR.login), false);
    assert.equal(humanRes.stdout.includes(REVIEWER.login), false);
    assert.equal(/@[A-Za-z0-9]/.test(humanRes.stdout), false);

    const fullRes = await runCli(["status", "--tenant", tenantDir, "--full"], { cwd: repoDir, env: {} });
    assert.equal(fullRes.code, 0);
    assert.match(fullRes.stdout, /# Fieldstation Full Ledger Status/);
    assert.match(fullRes.stdout, new RegExp(LANDED_SHA));
    assert.match(fullRes.stdout, /Integrity problems/);
    assert.equal(fullRes.stdout.includes(AUTHOR.login), false);
    assert.equal(fullRes.stdout.includes(REVIEWER.login), false);
  });

  test("AGENTS.md DAG: status-command.ts never imports @fieldstationsh/verifier", () => {
    const src = readFileSync(new URL("../src/status-command.ts", import.meta.url), "utf8");
    assert.equal(/@fieldstationsh\/verifier|packages\/verifier/.test(src), false);
  });
});
