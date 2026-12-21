import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { apiRoot, type Fetch, type GitHubResponse } from "@fieldstationsh/github";

import { runCli, type AgentBrief } from "../src/main.ts";
import { parseOutputTier, sanitizeGitHubMentions } from "../src/output.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const BASE_SHA = "1111111111111111111111111111111111111111";
const MERGE_BASE_SHA = "2222222222222222222222222222222222222222";
const C1_SHA = "f242075aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const C2_SHA = "6030aa0bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const FIRST_PARENT_SHA = "4444444444444444444444444444444444444444";
const SQUASH_SHA = "54924e4ccccccccccccccccccccccccccccccccc";
const TREE_SHA = "6666666666666666666666666666666666666666";

const AUTHOR = { id: 101, login: "alice-dev", type: "User" };
const REVIEWER = { id: 202, login: "bob-reviewer", type: "User" };
const BOT = { id: 303, login: "reviewbot[bot]", type: "Bot" };
const ROOT = "GET /repos/acme/shop";

const DIFF = [
  "diff --git a/src/pay.ts b/src/pay.ts",
  "index 1111111..2222222 100644",
  "--- a/src/pay.ts",
  "+++ a/src/pay.ts",
  "@@ -1,2 +1,3 @@",
  " export const fee = (n: number) => {",
  "-  return n;",
  "+  if (n < 0) throw new Error('bad');",
  "+  return n;",
  " };",
  "",
].join("\n");

const page1 = (p: string) => `${ROOT}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

function buildPrResponses(stage: "c1-approved" | "c2-stale" | "squash-merged"): Map<string, GitHubResponse> {
  const head = stage === "c1-approved" ? C1_SHA : C2_SHA;
  const merged = stage === "squash-merged";

  const responses = new Map<string, GitHubResponse>([
    [
      `${ROOT}/pulls/1`,
      {
        status: 200,
        body: {
          number: 1,
          state: merged ? "closed" : "open",
          merged,
          merge_commit_sha: merged ? SQUASH_SHA : null,
          merged_at: merged ? "2026-12-17T12:00:00Z" : null,
          merged_by: merged ? AUTHOR : null,
          created_at: "2026-12-17T09:00:00Z",
          user: AUTHOR,
          head: { sha: head },
          base: { sha: BASE_SHA },
          commits: stage === "c1-approved" ? 1 : 2,
          changed_files: 1,
          body: "Payment validation update.",
        },
      },
    ],
    [
      page1("pulls/1/reviews"),
      {
        status: 200,
        body: [
          {
            id: 7001,
            user: REVIEWER,
            state: "APPROVED",
            commit_id: C1_SHA,
            submitted_at: "2026-12-17T10:00:00Z",
          },
          {
            id: 7002,
            user: BOT,
            state: "COMMENTED",
            commit_id: C1_SHA,
            submitted_at: "2026-12-17T09:45:00Z",
          },
        ],
      },
    ],
    [
      page1("pulls/1/commits"),
      {
        status: 200,
        body: [
          {
            sha: C1_SHA,
            commit: { message: "Initial fix", committer: { date: "2026-12-17T09:10:00Z" }, tree: { sha: TREE_SHA } },
            parents: [{ sha: MERGE_BASE_SHA }],
          },
          ...(stage === "c1-approved"
            ? []
            : [
                {
                  sha: C2_SHA,
                  commit: { message: "Follow-up tweak", committer: { date: "2026-12-17T10:30:00Z" }, tree: { sha: TREE_SHA } },
                  parents: [{ sha: C1_SHA }],
                },
              ]),
        ],
      },
    ],
    [page1("pulls/1/files"), { status: 200, body: [{ filename: "src/pay.ts", previous_filename: null }] }],
    [`${ROOT}/compare/${BASE_SHA}...${head}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
    [
      page1(`commits/${C1_SHA}/check-runs?filter=all`),
      {
        status: 200,
        body: {
          check_runs: [
            {
              id: 5001,
              name: "ci/test",
              head_sha: C1_SHA,
              status: "completed",
              conclusion: "success",
              completed_at: "2026-12-17T09:30:00Z",
              html_url: "https://github.com/acme/shop/actions/runs/8001/job/5001",
              app: { slug: "github-actions" },
              check_suite: { id: 9001 },
            },
          ],
        },
      },
    ],
    [`${ROOT}/actions/runs?check_suite_id=9001`, { status: 200, body: { workflow_runs: [{ event: "pull_request" }] } }],
    [page1(`commits/${C1_SHA}/statuses`), { status: 200, body: [] }],
    [
      `${ROOT}/commits/${C1_SHA}`,
      {
        status: 200,
        body: {
          sha: C1_SHA,
          commit: { committer: { date: "2026-12-17T09:10:00Z" }, tree: { sha: TREE_SHA } },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: "src/pay.ts" }],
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

  if (stage !== "c1-approved") {
    responses.set(page1(`commits/${C2_SHA}/check-runs?filter=all`), {
      status: 200,
      body: {
        check_runs: [
          {
            id: 5002,
            name: "ci/test",
            head_sha: C2_SHA,
            status: "completed",
            conclusion: "success",
            completed_at: "2026-12-17T10:45:00Z",
            html_url: "https://github.com/acme/shop/actions/runs/8002/job/5002",
            app: { slug: "github-actions" },
            check_suite: { id: 9002 },
          },
        ],
      },
    });
    responses.set(`${ROOT}/actions/runs?check_suite_id=9002`, {
      status: 200,
      body: { workflow_runs: [{ event: "pull_request" }] },
    });
    responses.set(page1(`commits/${C2_SHA}/statuses`), { status: 200, body: [] });
    responses.set(`${ROOT}/commits/${C2_SHA}`, {
      status: 200,
      body: {
        sha: C2_SHA,
        commit: { committer: { date: "2026-12-17T10:30:00Z" }, tree: { sha: TREE_SHA } },
        parents: [{ sha: C1_SHA }],
        files: [{ filename: "src/pay.ts" }],
      },
    });
  }

  if (merged) {
    responses.set(page1(`commits/${SQUASH_SHA}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } });
    responses.set(page1(`commits/${SQUASH_SHA}/statuses`), { status: 200, body: [] });
    responses.set(`${ROOT}/commits/${SQUASH_SHA}`, {
      status: 200,
      body: {
        sha: SQUASH_SHA,
        commit: { committer: { date: "2026-12-17T12:00:00Z" }, tree: { sha: TREE_SHA } },
        parents: [{ sha: FIRST_PARENT_SHA }],
        files: [{ filename: "src/pay.ts" }],
      },
    });
    responses.set(`${ROOT}/compare/${MERGE_BASE_SHA}...${C2_SHA}`, { status: 200, body: DIFF });
    responses.set(`${ROOT}/compare/${FIRST_PARENT_SHA}...${SQUASH_SHA}`, {
      status: 200,
      body: DIFF.replace("@@ -1,2 +1,3 @@", "@@ -20,2 +20,3 @@"),
    });
  }

  return responses;
}

function makeRuntime(responses: Map<string, GitHubResponse>, time: string, seed = 0) {
  let n = seed;
  const fetchFn: Fetch = async (url) => {
    const request = `GET ${url.slice(apiRoot.length)}`;
    const r = responses.get(request) ?? { status: 404, body: { message: "Not Found" } };
    return {
      status: r.status ?? 500,
      headers: { get: () => null },
      text: async () => (typeof r.body === "string" ? r.body : JSON.stringify(r.body)),
    };
  };
  return {
    env: { GITHUB_TOKEN: "test-token" },
    resolveToken: () => "test-token",
    collectDeps: {
      now: () => time,
      random: () => (++n).toString(16).padStart(12, "0"),
      fetchFn,
    },
  };
}

/** Counts visible lines outside `<details>...</details>` blocks to verify <= 1 screen. */
function visibleLinesOutsideDetails(markdown: string): string[] {
  const withoutDetails = markdown.replace(/<details>[\s\S]*?<\/details>/g, "<details>...</details>");
  return withoutDetails.trimEnd().split("\n");
}

const BARE_MENTION = /(?<![A-Za-z0-9_`])@[A-Za-z0-9]/;

describe("output helpers", () => {
  test("parseOutputTier selects human, agent, and full cleanly", () => {
    assert.equal(parseOutputTier([]), "human");
    assert.equal(parseOutputTier(["--json"]), "agent");
    assert.equal(parseOutputTier(["--full"]), "full");
  });

  test("sanitizeGitHubMentions wraps @login and @app[bot] in backticks without mangling emails or code spans", () => {
    assert.equal(
      sanitizeGitHubMentions("Posted by @zhongruige and @coderabbitai[bot] (contact user@example.com)"),
      "Posted by `zhongruige` and `coderabbitai[bot]` (contact user@example.com)",
    );
    assert.equal(
      sanitizeGitHubMentions("Italic _@alice_ and adjacent `x`@victim and inline `keep @bob`"),
      "Italic _`alice`_ and adjacent `x` `victim` and inline `keep @bob`",
    );
    assert.equal(
      sanitizeGitHubMentions("Trailing @victim`x` and escaped \\`@ping\\`"),
      "Trailing `victim` `x` and escaped \\``ping`\\`",
    );
    assert.equal(
      sanitizeGitHubMentions("Unmatched `backtick\n\nNext para @victim and `ok`"),
      "Unmatched `backtick\n\nNext para `victim` and `ok`",
    );
  });

  test("fst --help prints unified usage and exits 0", async () => {
    const res = await runCli(["--help"]);
    assert.equal(res.code, 0);
    assert.match(res.stdout, /Fieldstation \(fst\)/);
    assert.match(res.stdout, /--json/);
    assert.match(res.stdout, /--full/);
  });
});

describe("fst collect + fst brief end-to-end (C1 -> C2 staleness + squash merge)", () => {
  test("tracks C1 approval, C2 staleness, and squash-merge patch-id equivalence across all 3 output tiers", async () => {
    const tenantDir = join(dir, "e2e-tenant");

    // 1. Collect C1 (approved)
    const c1 = await runCli(
      ["collect", "acme/shop#1", "--tenant", tenantDir, "--tenant-id", "acme"],
      makeRuntime(buildPrResponses("c1-approved"), "2026-12-17T10:15:00Z", 0),
    );
    assert.equal(c1.code, 0);
    assert.match(c1.stderr, /created/);
    assert.match(c1.stdout, /`f242075`/);
    assert.equal(BARE_MENTION.test(c1.stdout), false, "zero bare @mentions in human brief");

    // 2. Push C2 -> approval on C1 becomes stale
    const c2 = await runCli(
      ["collect", "acme/shop#1", "--tenant", tenantDir],
      makeRuntime(buildPrResponses("c2-stale"), "2026-12-17T11:00:00Z", 100),
    );
    assert.equal(c2.code, 0);
    assert.match(c2.stderr, /appended/);

    // Tier 1: Human brief via `fst brief` (no token/network needed)
    const briefHuman = await runCli(["brief", "acme/shop#1", "--tenant", tenantDir]);
    assert.equal(briefHuman.code, 0);
    assert.match(briefHuman.stdout, /# Verification brief: acme\/shop#1/);
    assert.match(briefHuman.stdout, /\*\*Status:\*\* Open · \*\*Head:\*\* `6030aa0`/);
    assert.match(briefHuman.stdout, /stale/i);
    assert.match(briefHuman.stdout, /`bob-reviewer`/);
    assert.match(briefHuman.stdout, /<details>/);
    assert.match(briefHuman.stdout, /<\/details>/);
    assert.match(briefHuman.stdout, new RegExp(C2_SHA));
    assert.equal(BARE_MENTION.test(briefHuman.stdout), false, "zero bare @mentions in human brief");
    const visible = visibleLinesOutsideDetails(briefHuman.stdout);
    assert.ok(visible.length <= 28, `human brief should stay <= 1 screen, got ${visible.length} lines`);

    // Tier 2: Agent JSON via `fst brief --json` (deterministic & bounded)
    const briefJson1 = await runCli(["brief", "acme/shop#1", "--tenant", tenantDir, "--json"]);
    const briefJson2 = await runCli(["brief", "acme/shop#1", "--tenant", tenantDir, "--json"]);
    assert.equal(briefJson1.code, 0);
    assert.equal(briefJson1.stdout, briefJson2.stdout, "--json output must be deterministic");
    assert.equal(BARE_MENTION.test(briefJson1.stdout), false, "zero bare @mentions in agent JSON");

    const parsed = JSON.parse(briefJson1.stdout) as AgentBrief;
    assert.equal(parsed.schema, "fieldstation-brief/1");
    assert.equal(parsed.pr, "acme/shop#1");
    assert.equal(parsed.state, "open");
    assert.equal(parsed.head, C2_SHA);
    assert.equal(parsed.landed, null);
    assert.ok(parsed.attention.some((a) => a.id === "no-approval-for-head"));
    assert.equal(parsed.ci.status, "stated");
    assert.equal(parsed.ci.passed, 1);
    assert.equal(parsed.stale.hasStale, true);
    assert.equal(parsed.stale.approvals.length, 1);
    assert.equal(parsed.stale.approvals[0]!.commit, C1_SHA);
    assert.equal(parsed.stale.approvals[0]!.forHead, "no");
    assert.equal(parsed.stale.evidenceOnEarlierCommits, 1);
    assert.deepEqual(parsed.stale.supersededCommits, [C1_SHA]);

    // Tier 3: Full HandoffReport via `fst brief --full`
    const briefFull = await runCli(["brief", "acme/shop#1", "--tenant", tenantDir, "--full"]);
    assert.equal(briefFull.code, 0);
    assert.match(briefFull.stdout, /# Handoff report: github\.com\/acme\/shop#1/);
    assert.match(briefFull.stdout, new RegExp(parsed.ledgerHead.hash));
    assert.match(briefFull.stdout, /From the collection log, not the ledger:/);

    // 3. Squash-merge PR -> patch-id reconciliation across all 3 tiers
    const mergedCollect = await runCli(
      ["collect", "acme/shop#1", "--tenant", tenantDir, "--json"],
      makeRuntime(buildPrResponses("squash-merged"), "2026-12-17T12:10:00Z", 200),
    );
    assert.equal(mergedCollect.code, 0);
    const mergedJson = JSON.parse(mergedCollect.stdout) as AgentBrief;
    assert.equal(mergedJson.state, "merged");
    assert.equal(mergedJson.head, C2_SHA);
    assert.deepEqual(mergedJson.landed, {
      sha: SQUASH_SHA,
      method: "unknown",
      relation: "patch-equivalent-established",
    });
    assert.equal(mergedJson.stale.hasStale, true);

    const mergedHuman = await runCli(["brief", "acme/shop#1", "--tenant", tenantDir]);
    assert.equal(mergedHuman.code, 0);
    assert.match(mergedHuman.stdout, /\*\*Status:\*\* Merged · \*\*Head:\*\* `6030aa0` → \*\*Landed:\*\* `54924e4` \(`patch-equivalent-established`\)/);
    assert.match(mergedHuman.stdout, /<details>/);
    assert.equal(BARE_MENTION.test(mergedHuman.stdout), false);
    assert.ok(visibleLinesOutsideDetails(mergedHuman.stdout).length <= 28);

    const mergedFull = await runCli(["brief", "acme/shop#1", "--tenant", tenantDir, "--full"]);
    assert.equal(mergedFull.code, 0);
    assert.match(mergedFull.stdout, /# Auditor report: github\.com\/acme\/shop#1/);
    assert.match(mergedFull.stdout, /patch-equivalent-established/);
  });

  test("rejects conflicting --json and --full flags and detects tampered ledgers", async () => {
    const conflict = await runCli(["brief", "acme/shop#1", "--json", "--full"]);
    assert.equal(conflict.code, 2);
    assert.match(conflict.stderr, /Cannot combine --json and --full/);

    const missing = await runCli(["brief", "acme/shop#99", "--tenant", join(dir, "nonexistent")]);
    assert.equal(missing.code, 1);
    assert.match(missing.stderr, /no tenant\.json/);

    // Tampered ledger is refused by fst brief
    const tenantDir = join(dir, "tamper-tenant");
    const init = await runCli(
      ["collect", "acme/shop#1", "--tenant", tenantDir, "--tenant-id", "acme"],
      makeRuntime(buildPrResponses("c1-approved"), "2026-12-17T10:15:00Z", 300),
    );
    assert.equal(init.code, 0);
    const ledgerPath = join(tenantDir, "ledgers", "github.com", "acme", "shop", "1.jsonl");
    const lines = readFileSync(ledgerPath, "utf8").split("\n").filter((l) => l !== "");
    writeFileSync(ledgerPath, `${lines.slice(0, -1).join("\n")}\n`);

    const tampered = await runCli(["brief", "acme/shop#1", "--tenant", tenantDir]);
    assert.equal(tampered.code, 1);
    assert.match(tampered.stderr, /cut or changed since/);
  });

  test("fst collect --json emits valid JSON when merged PR awaits merge diff", async () => {
    const tenantDir = join(dir, "awaits-merge-tenant");
    const responses = buildPrResponses("squash-merged");
    responses.set(`${ROOT}/compare/${FIRST_PARENT_SHA}...${SQUASH_SHA}`, { status: 502, body: null });
    const res = await runCli(
      ["collect", "acme/shop#1", "--tenant", tenantDir, "--tenant-id", "acme", "--json"],
      { ...makeRuntime(responses, "2026-12-17T12:15:00Z", 500), cwd: dir },
    );
    assert.equal(res.code, 0, res.stderr);
    const parsed = JSON.parse(res.stdout) as { schema: string; state: string; note: string };
    assert.equal(parsed.schema, "fieldstation-brief/1");
    assert.equal(parsed.state, "awaiting-merge");
    assert.match(parsed.note, /^No report\./);
  });

  test("CI/brief CLI modules never import @fieldstationsh/verifier (AGENTS.md DAG)", () => {
    const srcDir = new URL("../src/", import.meta.url);
    const files = ["main.ts", "commands.ts", "brief-format.ts", "output.ts", "init-command.ts", "doctor-command.ts"];
    const importVerifier = /(?:from|import\s*\()\s*["'](?:@fieldstationsh\/verifier|[^"']*packages\/verifier)/;
    const offenders = files.filter((f) => importVerifier.test(readFileSync(new URL(f, srcDir), "utf8")));
    assert.deepEqual(offenders, []);
  });
});
