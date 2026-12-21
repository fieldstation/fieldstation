import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { apiRoot, noGovernedInputs, tokenUser, type Fetch, type GitHubResponse } from "@fieldstationsh/github";

import { runCli, type AgentBrief } from "../src/main.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-op-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const BASE_SHA = "1111111111111111111111111111111111111111";
const MERGE_BASE_SHA = "2222222222222222222222222222222222222222";
const HEAD_SHA = "3333333333333333333333333333333333333333";
const TREE_SHA = "6666666666666666666666666666666666666666";

const AUTHOR = { id: 101, login: "alice-dev", type: "User" };
const REVIEWER = { id: 202, login: "bob-reviewer", type: "User" };
const ROOT = "GET /repos/acme/shop";
const page1 = (p: string) => `${ROOT}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

function makeResponses(tokenHolder: typeof AUTHOR): Map<string, GitHubResponse> {
  return new Map<string, GitHubResponse>([
    [tokenUser, { status: 200, body: tokenHolder }],
    [`GET /users/${AUTHOR.login}`, { status: 200, body: AUTHOR }],
    [`GET /users/${REVIEWER.login}`, { status: 200, body: REVIEWER }],
    [
      `${ROOT}/pulls/5`,
      {
        status: 200,
        body: {
          number: 5,
          state: "open",
          merged: false,
          merge_commit_sha: null,
          merged_at: null,
          merged_by: null,
          created_at: "2026-12-17T09:00:00Z",
          user: AUTHOR,
          head: { sha: HEAD_SHA },
          base: { sha: BASE_SHA },
          commits: 1,
          changed_files: 1,
          body: "Update payments module",
        },
      },
    ],
    [page1("pulls/5/reviews"), { status: 200, body: [] }],
    [
      page1("pulls/5/commits"),
      {
        status: 200,
        body: [
          {
            sha: HEAD_SHA,
            commit: { message: "Update payments", committer: { date: "2026-12-17T09:10:00Z" }, tree: { sha: TREE_SHA } },
            parents: [{ sha: MERGE_BASE_SHA }],
          },
        ],
      },
    ],
    [page1("pulls/5/files"), { status: 200, body: [{ filename: "src/payments/charge.ts", previous_filename: null }] }],
    [`${ROOT}/compare/${BASE_SHA}...${HEAD_SHA}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
    [
      page1(`commits/${HEAD_SHA}/check-runs?filter=all`),
      {
        status: 200,
        body: {
          check_runs: [
            {
              id: 5001,
              name: "ci/unit",
              head_sha: HEAD_SHA,
              status: "completed",
              conclusion: "success",
              completed_at: "2026-12-17T09:20:00Z",
              html_url: "https://github.com/acme/shop/actions/runs/8001/job/5001",
              app: { slug: "github-actions" },
              check_suite: { id: 9001 },
            },
          ],
        },
      },
    ],
    [`${ROOT}/actions/runs?check_suite_id=9001`, { status: 200, body: { workflow_runs: [{ event: "pull_request" }] } }],
    [page1(`commits/${HEAD_SHA}/statuses`), { status: 200, body: [] }],
    [
      `${ROOT}/commits/${HEAD_SHA}`,
      {
        status: 200,
        body: {
          sha: HEAD_SHA,
          commit: { committer: { date: "2026-12-17T09:10:00Z" }, tree: { sha: TREE_SHA } },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: "src/payments/charge.ts" }],
        },
      },
    ],
    [
      `${ROOT}/commits/${MERGE_BASE_SHA}`,
      {
        status: 200,
        body: {
          sha: MERGE_BASE_SHA,
          commit: { committer: { date: "2026-12-16T09:00:00Z" }, tree: { sha: TREE_SHA } },
          parents: [],
          files: [],
        },
      },
    ],
  ]);
}

function makeRuntime(tokenHolder: typeof AUTHOR, time: string, cwd: string, seed = 0) {
  const responses = makeResponses(tokenHolder);
  let n = seed;
  const fetchFn: Fetch = async (url) => {
    const req = `GET ${url.slice(apiRoot.length)}`;
    const r = responses.get(req) ?? { status: 404, body: { message: "Not Found" } };
    return {
      status: r.status ?? 500,
      headers: { get: () => null },
      text: async () => (typeof r.body === "string" ? r.body : JSON.stringify(r.body)),
    };
  };
  return {
    cwd,
    env: { GITHUB_TOKEN: "tok" },
    resolveToken: () => "tok",
    collectDeps: { now: () => time, random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
  };
}

describe("unified .fieldstation.json + fst link/judge/accept-risk/retract CLI", () => {
  test("drives path-matched obligations from .fieldstation.json and enforces --run-by, independence, and free-text guards", async () => {
    const repoDir = join(dir, "repo");
    const tenantDir = join(dir, "tenant");
    const configPath = join(dir, ".fieldstation.json");
    const governedPath = join(dir, "roster.json");

    writeFileSync(
      configPath,
      JSON.stringify({
        version: "1",
        policies: [
          {
            id: "payments-guard",
            risk: "high",
            paths: ["src/payments/**"],
            text: "Payment code changes require independent verification.",
          },
        ],
        sufficiencyRules: [{ id: "any-independent-human", role: null }],
      }),
    );
    writeFileSync(
      governedPath,
      JSON.stringify({
        ...noGovernedInputs,
        version: "roster-1",
        roster: [
          { actor: AUTHOR.login, human: "yes", ai: "no", roles: ["engineer"] },
          { actor: REVIEWER.login, human: "yes", ai: "no", roles: ["maintainer"] },
        ],
      }),
    );

    // 1. Collect PR with unified .fieldstation.json + external roster
    const collected = await runCli(
      ["collect", "acme/shop#5", "--tenant", tenantDir, "--tenant-id", "acme", "--config", configPath, "--governed", governedPath, "--json"],
      makeRuntime(REVIEWER, "2026-12-17T10:00:00Z", repoDir, 0),
    );
    assert.equal(collected.code, 0, collected.stderr);
    const brief1 = JSON.parse(collected.stdout) as AgentBrief;
    assert.equal(brief1.required.status, "stated");
    assert.equal(brief1.required.count, 1);
    const obId = brief1.required.obligations[0]!.id;
    assert.equal(brief1.required.obligations[0]!.policy, "payments-guard");

    // 2. Missing --run-by is always rejected with exit 2
    const noRunBy = await runCli(["link", "acme/shop#5", "--evidence", "cr-5001", "--obligation", obId]);
    assert.equal(noRunBy.code, 2);
    assert.match(noRunBy.stderr, /--run-by person\|agent is required/);

    // 3. Link evidence via fst link --run-by person
    const linked = await runCli(
      [
        "link",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--evidence",
        "cr-5001",
        "--obligation",
        obId,
        "--json",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:05:00Z", repoDir, 100),
    );
    assert.equal(linked.code, 0, linked.stderr);

    // 4. fst judge --run-by agent does NOT grant human-confirmed-in-scope
    const agentJudge = await runCli(
      [
        "judge",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "agent",
        "--obligation",
        obId,
        "--value",
        "human-confirmed-in-scope",
        "--scope",
        "Agent checked unit test output",
        "--reason",
        "Tests passed",
        "--evidence",
        "cr-5001",
        "--covers-whole-criterion",
        "--json",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:10:00Z", repoDir, 200),
    );
    assert.equal(agentJudge.code, 0, agentJudge.stderr);
    assert.match(agentJudge.stderr, /run by an agent.*does not count/i);
    const afterAgent = JSON.parse(agentJudge.stdout) as AgentBrief;
    assert.ok(
      Array.isArray(afterAgent.required.obligations[0]!.unresolved) &&
        afterAgent.required.obligations[0]!.unresolved.includes("sufficiency"),
      "agent confirmation must leave sufficiency unresolved",
    );

    // 5. PR-author self-judgment (--run-by person) also does NOT grant human-confirmed-in-scope
    const authorJudge = await runCli(
      [
        "judge",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--obligation",
        obId,
        "--value",
        "human-confirmed-in-scope",
        "--scope",
        "Author tested locally",
        "--reason",
        "Works on my machine",
        "--evidence",
        "cr-5001",
        "--covers-whole-criterion",
        "--json",
      ],
      makeRuntime(AUTHOR, "2026-12-17T10:15:00Z", repoDir, 300),
    );
    assert.equal(authorJudge.code, 0, authorJudge.stderr);
    assert.match(authorJudge.stderr, /PR author.*does not count/i);
    const afterAuthor = JSON.parse(authorJudge.stdout) as AgentBrief;
    assert.ok(
      Array.isArray(afterAuthor.required.obligations[0]!.unresolved) &&
        afterAuthor.required.obligations[0]!.unresolved.includes("sufficiency"),
      "PR author self-judgment must leave sufficiency unresolved",
    );

    // 6. Free text with @mention or secret is refused with exit 1
    const withMention = await runCli(
      [
        "judge",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--obligation",
        obId,
        "--value",
        "needs-review",
        "--scope",
        "Ask @alice-dev",
        "--reason",
        "Needs clarification",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:18:00Z", repoDir, 350),
    );
    assert.equal(withMention.code, 1);
    assert.match(withMention.stderr, /@ before a letter or digit/);

    const withSecret = await runCli(
      [
        "accept-risk",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--obligation",
        obId,
        "--scope",
        "Temporary bypass",
        "--reason",
        "Using token ghp_1234567890abcdefghij1234567890",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:19:00Z", repoDir, 360),
    );
    assert.equal(withSecret.code, 1);
    assert.match(withSecret.stderr, /secret or credential/);

    // 7. Independent human reviewer judgment DOES resolve sufficiency!
    const humanJudge = await runCli(
      [
        "judge",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--obligation",
        obId,
        "--value",
        "human-confirmed-in-scope",
        "--scope",
        "Independent reviewer verified payment charge logic and unit suite",
        "--reason",
        "Edge cases and negative charges verified cleanly",
        "--evidence",
        "cr-5001",
        "--covers-whole-criterion",
        "--json",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:20:00Z", repoDir, 400),
    );
    assert.equal(humanJudge.code, 0, humanJudge.stderr);
    const afterHuman = JSON.parse(humanJudge.stdout) as AgentBrief;
    const unresolved = afterHuman.required.obligations[0]!.unresolved;
    assert.ok(Array.isArray(unresolved) && !unresolved.includes("sufficiency"), "independent human judgment should resolve sufficiency");

    // 8. Accept-risk + retract cycle works cleanly
    const accepted = await runCli(
      [
        "accept-risk",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--obligation",
        obId,
        "--scope",
        "Residual staging lag",
        "--reason",
        "Acceptable for v1 rollout",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:25:00Z", repoDir, 500),
    );
    assert.equal(accepted.code, 0, accepted.stderr);
    const raMatch = /recorded (ra-[0-9a-f]{12})/.exec(accepted.stderr);
    assert.ok(raMatch !== null, `expected recorded ra-* in stderr: ${accepted.stderr}`);

    const retracted = await runCli(
      [
        "retract",
        "acme/shop#5",
        raMatch[1]!,
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--reason",
        "Staging lag resolved before release",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:30:00Z", repoDir, 600),
    );
    assert.equal(retracted.code, 0, retracted.stderr);
    assert.match(retracted.stderr, /retract appended/);
  });
});
