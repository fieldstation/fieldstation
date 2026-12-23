import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { after, describe, test } from "node:test";

import { EVIDENCE_BUNDLE_SCHEMA, sealEvidenceBundle } from "@fieldstationsh/core";
import {
  apiRoot,
  sha256Hex,
  tokenUser,
  type Fetch,
  type GitHubResponse,
  type PublishBriefResult,
  type PublishFetch,
} from "@fieldstationsh/github";

import { runCli } from "../src/main.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-publish-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const BASE_SHA = "1111111111111111111111111111111111111111";
const MERGE_BASE_SHA = "2222222222222222222222222222222222222222";
const HEAD_SHA = "6030aa0badb9399f4fc1a44abe9cdb04fcf7d3dc";
const TREE_SHA = "6666666666666666666666666666666666666666";
const AUTHOR = { id: 101, login: "alice-dev", type: "User" };
const ROOT = "GET /repos/acme/shop";
const page1 = (p: string) => `${ROOT}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

function collectResponses(): Map<string, GitHubResponse> {
  return new Map<string, GitHubResponse>([
    [tokenUser, { status: 200, body: AUTHOR }],
    [
      `${ROOT}/pulls/9`,
      {
        status: 200,
        body: {
          number: 9,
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
          body: "Feature update",
        },
      },
    ],
    [page1("pulls/9/reviews"), { status: 200, body: [] }],
    [
      page1("pulls/9/commits"),
      {
        status: 200,
        body: [
          {
            sha: HEAD_SHA,
            commit: { message: "Update", committer: { date: "2026-12-17T09:10:00Z" }, tree: { sha: TREE_SHA } },
            parents: [{ sha: MERGE_BASE_SHA }],
          },
        ],
      },
    ],
    [page1("pulls/9/files"), { status: 200, body: [{ filename: "src/app.ts", previous_filename: null }] }],
    [`${ROOT}/compare/${BASE_SHA}...${HEAD_SHA}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
    [page1(`commits/${HEAD_SHA}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } }],
    [page1(`commits/${HEAD_SHA}/statuses`), { status: 200, body: [] }],
    [
      `${ROOT}/commits/${HEAD_SHA}`,
      {
        status: 200,
        body: {
          sha: HEAD_SHA,
          commit: { committer: { date: "2026-12-17T09:10:00Z" }, tree: { sha: TREE_SHA } },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: "src/app.ts" }],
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

describe("fst publish CLI: human-gating, commit status, PR comment, and graceful artifact fallback", () => {
  test("refuses --run-by agent, missing --confirm, and --ci outside GitHub Actions", async () => {
    const agent = await runCli(["publish", "acme/shop#9", "--run-by", "agent", "--confirm"]);
    assert.equal(agent.code, 2);
    assert.match(agent.stderr, /human-gated.*--run-by agent/);

    const unconfirmed = await runCli(["publish", "acme/shop#9", "--run-by", "person"]);
    assert.equal(unconfirmed.code, 2);
    assert.match(unconfirmed.stderr, /--confirm/);

    const fakeCi = await runCli(["publish", "acme/shop#9", "--ci"], { env: {} });
    assert.equal(fakeCi.code, 2);
    assert.match(fakeCi.stderr, /GITHUB_ACTIONS=true/);

    const mixedCi = await runCli(["publish", "acme/shop#9", "--ci", "--run-by", "agent"], {
      env: { GITHUB_ACTIONS: "true", GITHUB_RUN_ID: "123", GITHUB_REPOSITORY: "acme/shop", GITHUB_TOKEN: "tok" },
    });
    assert.equal(mixedCi.code, 2);
    assert.match(mixedCi.stderr, /Cannot combine --ci/);

    // --ci must require GITHUB_TOKEN directly (never fall back to personal gh auth token)
    const noCiToken = await runCli(["publish", "acme/shop#9", "--ci"], {
      env: { GITHUB_ACTIONS: "true", GITHUB_RUN_ID: "123", GITHUB_REPOSITORY: "acme/shop" },
      resolveToken: () => "personal-gh-token",
    });
    assert.equal(noCiToken.code, 2);
    assert.match(noCiToken.stderr, /GITHUB_TOKEN/);

    // Local --run-by person --confirm MUST fail closed on non-TTY stdin before resolving token or calling GitHub
    let tokenResolved = false;
    const nonTtyInput = new PassThrough();
    const nonTty = await runCli(["publish", "acme/shop#9", "--run-by", "person", "--confirm"], {
      env: { GITHUB_TOKEN: "tok" },
      stdin: nonTtyInput,
      resolveToken: () => {
        tokenResolved = true;
        return "tok";
      },
    });
    assert.equal(nonTty.code, 2);
    assert.equal(tokenResolved, false, "non-TTY refusal must fail before resolving GitHub token");
    assert.match(nonTty.stderr, /interactive TTY confirmation prompt/);
  });

  test("publishes SHA-bound commit status, sanitized upserted comment, and Markdown PR Artifact (with graceful fallback)", async () => {
    const tenantDir = join(dir, "pub-tenant");
    const responses = collectResponses();
    let n = 0;
    const fetchFn: Fetch = async (url) => {
      const req = `GET ${url.slice(apiRoot.length)}`;
      const r = responses.get(req) ?? { status: 404, body: { message: "Not Found" } };
      return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
    };

    const collected = await runCli(["collect", "acme/shop#9", "--tenant", tenantDir, "--tenant-id", "acme"], {
      cwd: dir,
      env: { GITHUB_TOKEN: "tok" },
      resolveToken: () => "tok",
      collectDeps: { now: () => "2026-12-17T10:00:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
    });
    assert.equal(collected.code, 0, collected.stderr);

    const postedComments: string[] = [];
    const postedStatuses: { url: string; body: Record<string, unknown> }[] = [];
    const publishFetch: PublishFetch = async (url, init) => {
      if (init.method === "GET" && url.includes("/comments")) return { status: 200, text: async () => "[]" };
      if (init.method === "POST" && url.endsWith("/comments")) {
        postedComments.push((JSON.parse(init.body!) as { body: string }).body);
        return {
          status: 201,
          text: async () => JSON.stringify({ id: 888, html_url: "https://github.com/acme/shop/pull/9#issuecomment-888" }),
        };
      }
      if (init.method === "POST" && url.includes("/statuses/")) {
        postedStatuses.push({ url, body: JSON.parse(init.body!) as Record<string, unknown> });
        return { status: 201, text: async () => "{}" };
      }
      return { status: 404, text: async () => "{}" };
    };

    // 1. Human-confirmed local publish via interactive TTY prompt renders 3-part summary & degrades gracefully when gh-pr-artifact is missing
    let capturedLocalGhArgs: readonly string[] = [];
    const ttyIn = Object.assign(new PassThrough(), { isTTY: true as const });
    const promptOut = new PassThrough();
    let promptText = "";
    promptOut.setEncoding("utf8").on("data", (chunk: string) => {
      promptText += chunk;
    });
    ttyIn.end("y\n");
    const localPub = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm", "--attach", "./shot.png#Login screen", "--json"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        stdin: ttyIn,
        promptOutput: promptOut,
        collectDeps: { now: () => "2026-12-17T10:05:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
        execGh: (args) => {
          capturedLocalGhArgs = args;
          return { status: 1, stdout: "", stderr: 'unknown command "pr-artifact" for "gh"' };
        },
      },
    );
    assert.equal(localPub.code, 0, localPub.stderr);
    assert.match(promptText, /1\. Source:\s+local PR ledger/);
    assert.match(promptText, new RegExp(`2\\. Action:\\s+acme/shop#9 @ ${HEAD_SHA}`));
    assert.match(promptText, /3\. Data leaving:\s+1 --attach file · 0 withheld captures excluded · notes\.json excluded · zero secrets \/ zero PII/);
    assert.match(promptText, /Confirm publish to GitHub\? \[y\/N\]:/);
    assert.ok(capturedLocalGhArgs.includes("--attach"));
    assert.ok(capturedLocalGhArgs.includes("./shot.png#Login screen"));
    assert.match(localPub.stderr, /Notice:.*gh-pr-artifact/);
    const localResult = JSON.parse(localPub.stdout) as PublishBriefResult;
    assert.equal(localResult.commitSha, HEAD_SHA);
    assert.equal(localResult.artifact.status, "skipped");
    assert.equal(localResult.comment.status, "created");
    assert.equal(localResult.commitStatus.status, "published");
    assert.equal(postedStatuses[0]!.url, `${apiRoot}/repos/acme/shop/statuses/${HEAD_SHA}`);
    assert.equal(postedStatuses[0]!.body.context, "Fieldstation");
    assert.equal(postedStatuses[0]!.body.target_url, "https://github.com/acme/shop/pull/9#issuecomment-888");
    assert.equal(/(?<![A-Za-z0-9_`])@[A-Za-z0-9]/.test(postedComments[0]!), false, "published comment must have zero bare @mentions");
    assert.match(postedComments[0]!, /<!-- fieldstation:brief:user-101 -->/);

    // 1b. Declining, EOF, or an already-ended TTY stream aborts cleanly with zero token resolutions and zero GitHub calls
    let networkCallsAfterDecline = 0;
    let tokenCallsAfterDecline = 0;
    const trackingFetch: Fetch = async (url, init) => {
      networkCallsAfterDecline++;
      return fetchFn(url, init);
    };
    const trackingPublishFetch: PublishFetch = async (url, init) => {
      networkCallsAfterDecline++;
      return publishFetch(url, init);
    };
    for (const inputPayload of ["n\n", "\n", ""]) {
      const declineIn = Object.assign(new PassThrough(), { isTTY: true as const });
      const declineOut = new PassThrough();
      declineIn.end(inputPayload);
      const declined = await runCli(
        ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm"],
        {
          cwd: dir,
          env: { GITHUB_TOKEN: "tok" },
          resolveToken: () => {
            tokenCallsAfterDecline++;
            return "tok";
          },
          stdin: declineIn,
          promptOutput: declineOut,
          collectDeps: { now: () => "2026-12-17T10:05:30Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn: trackingFetch },
          publishFetch: trackingPublishFetch,
        },
      );
      assert.equal(declined.code, 1);
      assert.match(declined.stderr, /Publish cancelled; nothing was sent to GitHub/);
    }
    const alreadyEndedIn = Object.assign(new PassThrough(), { isTTY: true as const });
    alreadyEndedIn.resume();
    await new Promise<void>((resolveEnd) => {
      alreadyEndedIn.once("end", resolveEnd);
      alreadyEndedIn.end();
    });
    const endedRes = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => {
          tokenCallsAfterDecline++;
          return "tok";
        },
        stdin: alreadyEndedIn,
        promptOutput: new PassThrough(),
        collectDeps: { now: () => "2026-12-17T10:05:35Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn: trackingFetch },
        publishFetch: trackingPublishFetch,
      },
    );
    assert.equal(endedRes.code, 1);
    assert.match(endedRes.stderr, /Publish cancelled; nothing was sent to GitHub/);
    assert.equal(tokenCallsAfterDecline, 0, "declining TTY confirmation must never invoke user-presence token helper");
    assert.equal(networkCallsAfterDecline, 0, "declining TTY confirmation must never issue GitHub API calls");

    // 2. CI publish with PR Artifact enabled succeeds (headless non-TTY stdin) and deep-links commit status to artifact URL
    const ciPub = await runCli(["publish", "acme/shop#9", "--tenant", tenantDir, "--ci"], {
      cwd: dir,
      env: {
        GITHUB_TOKEN: "tok",
        GITHUB_ACTIONS: "true",
        GITHUB_WORKFLOW: "CI",
        GITHUB_RUN_ID: "424242",
        GITHUB_REPOSITORY: "acme/shop",
      },
      collectDeps: { now: () => "2026-12-17T10:06:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
      publishFetch,
      execGh: (args, ghOpts) => {
        assert.equal(ghOpts?.token, "tok");
        assert.ok(args.includes("--type"));
        assert.ok(args.includes("generic"));
        assert.ok(args.includes(HEAD_SHA));
        assert.equal(args.includes("embedded_html"), false);
        return { status: 0, stdout: "https://github.com/acme/shop/pull/9/artifacts/55\n", stderr: "" };
      },
    });
    assert.equal(ciPub.code, 0, ciPub.stderr);
    assert.match(ciPub.stdout, /PR Artifact: published \(https:\/\/github\.com\/acme\/shop\/pull\/9\/artifacts\/55\)/);
    assert.equal(postedStatuses[1]!.body.target_url, "https://github.com/acme/shop/pull/9/artifacts/55");

    // 3. Refuses attaching files inside tenant directory (protects identity-map.json PII)
    const piiAttach = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm", "--attach", join(tenantDir, "identity-map.json")],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        publishConfirm: () => true,
        collectDeps: { now: () => "2026-12-17T10:07:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
      },
    );
    assert.equal(piiAttach.code, 1);
    assert.match(piiAttach.stderr, /inside tenant directory/);

    // 4. Refuses publishing when live PR head has moved past the ledger head
    const staleHeadFetch: Fetch = async (url) => {
      const req = `GET ${url.slice(apiRoot.length)}`;
      if (req === `${ROOT}/pulls/9`) {
        const base = responses.get(req)!.body as Record<string, unknown>;
        return {
          status: 200,
          headers: { get: () => null },
          text: async () => JSON.stringify({ ...base, head: { sha: "e".repeat(40) } }),
        };
      }
      const r = responses.get(req) ?? { status: 404, body: {} };
      return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
    };
    const stalePub = await runCli(["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm"], {
      cwd: dir,
      env: { GITHUB_TOKEN: "tok" },
      resolveToken: () => "tok",
      publishConfirm: () => true,
      collectDeps: { now: () => "2026-12-17T10:08:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn: staleHeadFetch },
      publishFetch,
    });
    assert.equal(stalePub.code, 1);
    assert.match(stalePub.stderr, /Live PR head .* differs from ledger head/);

    // 4b. Refuses publishing open ledger when live PR is already merged on GitHub
    const mergedLiveFetch: Fetch = async (url) => {
      const req = `GET ${url.slice(apiRoot.length)}`;
      if (req === `${ROOT}/pulls/9`) {
        const base = responses.get(req)!.body as Record<string, unknown>;
        return {
          status: 200,
          headers: { get: () => null },
          text: async () => JSON.stringify({ ...base, merged: true }),
        };
      }
      const r = responses.get(req) ?? { status: 404, body: {} };
      return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
    };
    const mergedLivePub = await runCli(["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm"], {
      cwd: dir,
      env: { GITHUB_TOKEN: "tok" },
      resolveToken: () => "tok",
      publishConfirm: () => true,
      collectDeps: { now: () => "2026-12-17T10:08:30Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn: mergedLiveFetch },
      publishFetch,
    });
    assert.equal(mergedLivePub.code, 1);
    assert.match(mergedLivePub.stderr, /now merged on GitHub/);

    // 5. Refuses local publish when GET /user fails (no fallback to shared "local" marker)
    const badUserFetch: Fetch = async (url) => {
      const req = `GET ${url.slice(apiRoot.length)}`;
      if (req === tokenUser) return { status: 403, headers: { get: () => null }, text: async () => "{}" };
      const r = responses.get(req) ?? { status: 404, body: {} };
      return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
    };
    const noUserPub = await runCli(["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm"], {
      cwd: dir,
      env: { GITHUB_TOKEN: "tok" },
      resolveToken: () => "tok",
      publishConfirm: () => true,
      collectDeps: { now: () => "2026-12-17T10:09:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn: badUserFetch },
      publishFetch,
    });
    assert.equal(noUserPub.code, 1);
    assert.match(noUserPub.stderr, /GET \/user/);

    // 6. Refuses publishing when tenant lock file exists or ledger/log is corrupted
    const lockFile = join(tenantDir, "lock");
    writeFileSync(lockFile, "locked");
    const lockedPub = await runCli(["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm"], {
      cwd: dir,
      env: { GITHUB_TOKEN: "tok" },
      resolveToken: () => "tok",
      publishConfirm: () => true,
      collectDeps: { now: () => "2026-12-17T10:10:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
      publishFetch,
    });
    rmSync(lockFile, { force: true });
    assert.equal(lockedPub.code, 1);
    assert.match(lockedPub.stderr, /lock.*exists/);

    const logFile = join(tenantDir, "collection-log.jsonl");
    writeFileSync(logFile, `${readFileSync(logFile, "utf8")}{not-valid-json\n`);
    const badLogPub = await runCli(["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm"], {
      cwd: dir,
      env: { GITHUB_TOKEN: "tok" },
      resolveToken: () => "tok",
      publishConfirm: () => true,
      collectDeps: { now: () => "2026-12-17T10:11:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
      publishFetch,
    });
    assert.equal(badLogPub.code, 1);
    assert.match(badLogPub.stderr, /refusing to publish without integrity verification/);
  });

  test("fst collect --bundle and fst publish --run hand off verified local captures and refuse stale runs", async () => {
    const tenantDir = join(dir, "run-handoff-tenant");
    const responses = collectResponses();
    let n = 0;
    const fetchFn: Fetch = async (url) => {
      const req = `GET ${url.slice(apiRoot.length)}`;
      const r = responses.get(req) ?? { status: 404, body: { message: "Not Found" } };
      return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
    };

    const pngBytes = "png-capture-bytes-for-pr9";
    const pngHash = sha256Hex(pngBytes);
    const makeBundle = (runId: string, checkedSha: string) =>
      sealEvidenceBundle(
        {
          schema: EVIDENCE_BUNDLE_SCHEMA,
          exported_at: "2026-12-17T09:59:00Z",
          change: {
            host: "github.com",
            repo: "acme/shop",
            pr: 9,
            head_sha: HEAD_SHA,
            checked_sha: checkedSha,
            build_state: "known",
            pr_head_served: checkedSha === HEAD_SHA,
          },
          run: {
            id: runId,
            kind: "review",
            follows: null,
            started_at: "2026-12-17T09:55:00Z",
            ended_at: "2026-12-17T09:58:00Z",
            end: "completed",
            change_verified: true,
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
            initiated_by: { actor_id: "act-123456789abc", github_login_hash: null, is_pr_author: false },
          },
          risk_and_scope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
          checks: [
            {
              id: "chk-1",
              text_hash: sha256Hex("Feature works"),
              source: "ticket",
              outcome: "passed",
              basis: "seen",
              evidence_hashes: [pngHash],
            },
          ],
          limits: [],
          findings: [],
          human_post: null,
        },
        sha256Hex,
        true,
      );

    const freshDir = join(tenantDir, "runs", "verify-fresh");
    mkdirSync(join(freshDir, "captures"), { recursive: true });
    const freshBundlePath = join(freshDir, "bundle.json");
    writeFileSync(freshBundlePath, JSON.stringify(makeBundle("verify-fresh", HEAD_SHA)));
    writeFileSync(join(freshDir, "captures", "01-pass.png"), pngBytes);
    writeFileSync(
      join(freshDir, "replay.json"),
      JSON.stringify({
        schema: "fieldstation-replay/1",
        run_id: "verify-fresh",
        frames: [
          { seq: 1, capture_sha256: pngHash, withheld_reason: null },
          { seq: 2, capture_sha256: sha256Hex("secret-png"), withheld_reason: "credential_visible" },
        ],
      }),
    );

    const staleDir = join(tenantDir, "runs", "verify-stale");
    mkdirSync(staleDir, { recursive: true });
    writeFileSync(join(staleDir, "bundle.json"), JSON.stringify(makeBundle("verify-stale", "9".repeat(40))));

    // Collect ingesting the local bundle
    const collected = await runCli(
      ["collect", "acme/shop#9", "--tenant", tenantDir, "--tenant-id", "acme", "--bundle", freshBundlePath],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        collectDeps: { now: () => "2026-12-17T10:00:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
      },
    );
    assert.equal(collected.code, 0, collected.stderr);

    const postedComments: string[] = [];
    const publishFetch: PublishFetch = async (url, init) => {
      if (init.method === "GET" && url.includes("/comments")) return { status: 200, text: async () => "[]" };
      if (init.method === "POST" && url.endsWith("/comments")) {
        postedComments.push((JSON.parse(init.body!) as { body: string }).body);
        return { status: 201, text: async () => JSON.stringify({ id: 901, html_url: "https://github.com/acme/shop/pull/9#issuecomment-901" }) };
      }
      if (init.method === "POST" && url.includes("/statuses/")) return { status: 201, text: async () => "{}" };
      return { status: 404, text: async () => "{}" };
    };

    let ghArgs: readonly string[] = [];
    const runTtyIn = Object.assign(new PassThrough(), { isTTY: true as const });
    const runPromptOut = new PassThrough();
    let runPromptText = "";
    runPromptOut.setEncoding("utf8").on("data", (chunk: string) => {
      runPromptText += chunk;
    });
    runTtyIn.end("yes\n");
    const pubFresh = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm", "--run", "verify-fresh"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        stdin: runTtyIn,
        promptOutput: runPromptOut,
        collectDeps: { now: () => "2026-12-17T10:05:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
        execGh: (args) => {
          ghArgs = args;
          return { status: 0, stdout: "https://github.com/acme/shop/pull/9/artifacts/77\n", stderr: "" };
        },
      },
    );
    assert.equal(pubFresh.code, 0, pubFresh.stderr);
    assert.match(runPromptText, /1\. Source:\s+claude-code \(model: claude-sonnet-4-6, confinement: agent-settings\) · run verify-fresh/);
    assert.match(runPromptText, new RegExp(`2\\. Action:\\s+acme/shop#9 @ ${HEAD_SHA}`));
    assert.match(runPromptText, /3\. Data leaving:\s+1 verified capture · 1 withheld capture excluded · notes\.json excluded · zero secrets \/ zero PII/);
    assert.ok(ghArgs.some((a) => a.includes("01-pass.png")));
    assert.match(postedComments[0]!, /Local behavioral verification \(`claimed`\)/);
    assert.match(postedComments[0]!, /verify-fresh/);

    const pubStale = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm", "--run", "verify-stale"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        publishConfirm: () => true,
        collectDeps: { now: () => "2026-12-17T10:06:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
      },
    );
    assert.equal(pubStale.code, 1);
    assert.match(pubStale.stderr, /not current head|pr_head_served/);

    // Refuses --ci combined with --run (local runs are strictly human-gated)
    const ciWithRun = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--ci", "--run", "verify-fresh"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok", GITHUB_ACTIONS: "true" },
        resolveToken: () => "tok",
        collectDeps: { now: () => "2026-12-17T10:07:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
      },
    );
    assert.equal(ciWithRun.code, 2);
    assert.match(ciWithRun.stderr, /Cannot combine --ci with --run/);

    // Refuses publishing an un-ingested failing local run alongside a non-failure commit status
    const failRunDir = join(tenantDir, "runs", "verify-failed-run");
    mkdirSync(failRunDir, { recursive: true });
    const { integrity: _dropFailInt, ...failBase } = makeBundle("verify-failed-run", HEAD_SHA);
    const failingBundle = sealEvidenceBundle(
      {
        ...failBase,
        run: {
          ...failBase.run,
          change_verified: false,
        },
        checks: [
          {
            ...failBase.checks[0]!,
            outcome: "failed",
          },
        ],
      },
      sha256Hex,
      true,
    );
    writeFileSync(join(failRunDir, "bundle.json"), JSON.stringify(failingBundle));
    const pubFailingRun = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm", "--run", "verify-failed-run"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        publishConfirm: () => true,
        collectDeps: { now: () => "2026-12-17T10:08:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
      },
    );
    assert.equal(pubFailingRun.code, 1);
    assert.match(pubFailingRun.stderr, /graded reported-failure/);

    // Refuses publishing when local bundle.json was swapped after ledger ingestion (digest mismatch)
    const { integrity: _dropSwapInt, ...swapBase } = makeBundle("verify-fresh", HEAD_SHA);
    const swappedFresh = sealEvidenceBundle(
      {
        ...swapBase,
        exported_at: "2026-12-17T09:59:59Z",
      },
      sha256Hex,
      true,
    );
    writeFileSync(freshBundlePath, JSON.stringify(swappedFresh));
    const pubDigestMismatch = await runCli(
      ["publish", "acme/shop#9", "--tenant", tenantDir, "--run-by", "person", "--confirm", "--run", "verify-fresh"],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        publishConfirm: () => true,
        collectDeps: { now: () => "2026-12-17T10:09:00Z", random: () => (++n).toString(16).padStart(12, "0"), fetchFn },
        publishFetch,
      },
    );
    assert.equal(pubDigestMismatch.code, 1);
    assert.match(pubDigestMismatch.stderr, /differs from the ledger's recorded/);
  });
});
