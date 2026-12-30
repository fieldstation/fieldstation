import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  buildEvidenceSignaturePayload,
  sealEvidenceBundle,
  type TypedEntry,
  type VerificationEvidenceBundleBody,
} from "@fieldstationsh/core";
import {
  apiRoot,
  noGovernedInputs,
  readLedgerFile,
  sha256Hex,
  signPayloadWithSsh,
  tokenUser,
  writeDetachedSignatureFile,
  type Fetch,
  type GitHubResponse,
} from "@fieldstationsh/github";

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

    // 9. Optional SSH signing (`--sign`): refuses `--run-by agent --sign`, signs `fst judge` & `fst accept-risk`,
    //    writes detached `.sig.json`, and keeps author-signed judgments rejected for sufficiency
    const agentSign = await runCli([
      "judge",
      "acme/shop#5",
      "--run-by",
      "agent",
      "--sign",
      "--obligation",
      obId,
      "--value",
      "needs-review",
      "--scope",
      "s",
      "--reason",
      "r",
    ]);
    assert.equal(agentSign.code, 2);
    assert.match(agentSign.stderr, /SSH operator signing \(--sign\) requires --run-by person/);

    // --allowed-signers and --bundle require --sign (no silent flag drop)
    const orphanAllowed = await runCli([
      "judge",
      "acme/shop#5",
      "--run-by",
      "person",
      "--allowed-signers",
      "/tmp/allowed_signers",
      "--obligation",
      obId,
      "--value",
      "needs-review",
      "--scope",
      "s",
      "--reason",
      "r",
    ]);
    assert.equal(orphanAllowed.code, 2);
    assert.match(orphanAllowed.stderr, /--allowed-signers requires --sign/);

    const orphanBundle = await runCli([
      "accept-risk",
      "acme/shop#5",
      "--run-by",
      "person",
      "--bundle",
      "/tmp/bundle.json",
      "--obligation",
      obId,
      "--scope",
      "s",
      "--reason",
      "r",
    ]);
    assert.equal(orphanBundle.code, 2);
    assert.match(orphanBundle.stderr, /--bundle requires --sign/);

    const keyDir = join(dir, "ssh-keys");
    mkdirSync(keyDir, { recursive: true });
    const reviewerKeyPath = join(keyDir, "reviewer_ed25519");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", reviewerKeyPath], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const allowedSignersPath = join(keyDir, "allowed_signers");
    writeFileSync(allowedSignersPath, `bob-reviewer ${readFileSync(`${reviewerKeyPath}.pub`, "utf8").trim()}\n`);

    const signedJudge = await runCli(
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
        "--sign",
        "--signing-key",
        reviewerKeyPath,
        "--allowed-signers",
        allowedSignersPath,
        "--obligation",
        obId,
        "--value",
        "human-confirmed-in-scope",
        "--scope",
        "Signed independent verification of payment logic",
        "--reason",
        "Cryptographically attested with hardware/SSH key",
        "--evidence",
        "cr-5001",
        "--covers-whole-criterion",
        "--full",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:35:00Z", repoDir, 700),
    );
    assert.equal(signedJudge.code, 0, signedJudge.stderr);
    assert.match(signedJudge.stderr, /SSH attestation: verified \(local, SHA256:[^,]+, principal bob-reviewer\)/);
    assert.match(signedJudge.stdout, /SSH attestation: `verified` \(`local`, `SHA256:[^`]+`, principal `bob-reviewer`\)/);
    const sigMatch = /-> (.+\.sig\.json)/.exec(signedJudge.stderr);
    assert.ok(sigMatch !== null && existsSync(sigMatch[1]!), "detached signature file should be written under attestations/");

    // Author-signed judgment still never grants independent human sufficiency
    const authorSigned = await runCli(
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
        "--sign",
        "--signing-key",
        reviewerKeyPath,
        "--allowed-signers",
        allowedSignersPath,
        "--obligation",
        obId,
        "--value",
        "human-confirmed-in-scope",
        "--scope",
        "Author signed own PR",
        "--reason",
        "Hardware key does not override independence",
        "--evidence",
        "cr-5001",
        "--covers-whole-criterion",
        "--json",
      ],
      makeRuntime(AUTHOR, "2026-12-17T10:36:00Z", repoDir, 750),
    );
    assert.equal(authorSigned.code, 0, authorSigned.stderr);
    assert.match(authorSigned.stderr, /PR author.*does not count/i);

    // accept-risk --sign without --allowed-signers records honest `unverified` local attestation
    const signedAccept = await runCli(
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
        "--sign",
        "--signing-key",
        reviewerKeyPath,
        "--obligation",
        obId,
        "--scope",
        "Signed risk acceptance",
        "--reason",
        "Tracked in follow-up issue",
      ],
      makeRuntime(REVIEWER, "2026-12-17T10:37:00Z", repoDir, 800),
    );
    assert.equal(signedAccept.code, 0, signedAccept.stderr);
    assert.match(signedAccept.stderr, /SSH attestation: unverified \(local, SHA256:/);
  });

  test("CI collect verifies signed bundle directory against allowed_signers to upgrade provenance to established while preserving human independence", async () => {
    const repoDir = join(dir, "ci-signing-repo");
    const tenantDir = join(dir, "ci-signing-tenant");
    const keyDir = join(dir, "ci-signing-keys");
    const bundlesDir = join(dir, "ci-signing-bundles");
    const signedRunDir = join(bundlesDir, "verify-ci-001");
    const unsignedRunDir = join(dir, "ci-unsigned-bundle");
    const unauthorizedRunDir = join(dir, "ci-unauthorized-bundle");
    mkdirSync(repoDir, { recursive: true });
    mkdirSync(keyDir, { recursive: true });
    mkdirSync(signedRunDir, { recursive: true });
    mkdirSync(unsignedRunDir, { recursive: true });
    mkdirSync(unauthorizedRunDir, { recursive: true });

    const configPath = join(repoDir, ".fieldstation.json");
    writeFileSync(
      configPath,
      JSON.stringify({
        version: "1",
        policies: [
          {
            id: "payments-change",
            risk: "high",
            paths: ["src/payments/**"],
            text: "Payment logic changes require independent human verification on head SHA.",
          },
        ],
      }),
    );

    const governedPath = join(dir, "ci-governed.json");
    writeFileSync(
      governedPath,
      JSON.stringify({
        ...noGovernedInputs,
        version: "1",
        roster: [
          { actor: AUTHOR.login, human: "yes", ai: "no", roles: ["reviewer"] },
          { actor: REVIEWER.login, human: "yes", ai: "no", roles: ["reviewer"] },
        ],
        sufficiencyRules: [{ id: "sr-rev", role: "reviewer" }],
        authorizationRules: [],
      }),
    );

    const reviewerKey = join(keyDir, "reviewer_ed25519");
    const unauthorizedKey = join(keyDir, "unauthorized_ed25519");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", reviewerKey], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", unauthorizedKey], {
      stdio: ["ignore", "pipe", "pipe"],
    });

    const allowedSignersPath = join(keyDir, "allowed_signers");
    writeFileSync(allowedSignersPath, `bob-reviewer ${readFileSync(`${reviewerKey}.pub`, "utf8").trim()}\n`);

    const makeBundle = (runId: string) => {
      const body: VerificationEvidenceBundleBody = {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: "2026-12-17T09:50:00Z",
        change: {
          host: "github.com",
          repo: "acme/shop",
          pr: 5,
          head_sha: HEAD_SHA,
          checked_sha: HEAD_SHA,
          build_state: "known",
          pr_head_served: true,
        },
        run: {
          id: runId,
          kind: "review",
          follows: null,
          started_at: "2026-12-17T09:45:00Z",
          ended_at: "2026-12-17T09:49:00Z",
          end: "completed",
          change_verified: true,
        },
        execution: {
          executor_kind: "claude-code",
          model: "claude-sonnet-4-6",
          confinement: "container",
          guarantees: {
            confined: true,
            fenced: false,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 1,
            own_agent: false,
          },
          initiated_by: {
            actor_id: "act-reviewer-001",
            github_login_hash: sha256Hex(REVIEWER.login),
            is_pr_author: false,
          },
        },
        risk_and_scope: {
          depth: "deep",
          tier: "high",
          matched_areas: [{ name: "payments", risk: "high" }],
          skipped_reason: null,
        },
        checks: [
          {
            id: "chk-pay-1",
            text_hash: sha256Hex("Charge succeeds"),
            source: "ticket",
            outcome: "passed",
            basis: "seen",
            evidence_hashes: [sha256Hex("capture-1")],
          },
        ],
        limits: [],
        findings: [],
        human_post: null,
      };
      return sealEvidenceBundle(body, sha256Hex, true);
    };

    const signedBundle = makeBundle("verify-ci-001");
    writeFileSync(join(signedRunDir, "bundle.json"), JSON.stringify(signedBundle, null, 2));
    const sigPayload = buildEvidenceSignaturePayload(
      signedBundle,
      "bob-reviewer",
      "2026-12-17T09:51:00Z",
    );
    writeDetachedSignatureFile(
      join(signedRunDir, "bundle.sig.json"),
      signPayloadWithSsh(sigPayload, { signingKey: reviewerKey }),
    );

    const ciRuntime = (tokenHolder: typeof AUTHOR, now: string, seed: number) => ({
      ...makeRuntime(tokenHolder, now, repoDir, seed),
      env: {
        GITHUB_TOKEN: "test-token",
        GITHUB_ACTIONS: "true",
        GITHUB_RUN_ID: "987654321",
        GITHUB_REPOSITORY: "acme/shop",
        GITHUB_SERVER_URL: "https://github.com",
      },
    });

    const latestAssessment = (tDir: string, obligationId: string) => {
      const ledgerPath = join(tDir, "ledgers", "github.com", "acme", "shop", "5.jsonl");
      const ledger = readLedgerFile(ledgerPath);
      assert.deepEqual(ledger.errors, []);
      const assess = (ledger.entries as unknown as readonly TypedEntry[])
        .filter((e): e is TypedEntry<"assessment"> => e.kind === "assessment" && e.obligation.id === obligationId)
        .at(-1);
      assert.ok(assess, `expected assessment for ${obligationId}`);
      return { ledger, assess };
    };

    // 1. CI collect ingesting directory `--bundle <dir>` with `--governed` + `--allowed-signers`
    const collected = await runCli(
      [
        "collect",
        "acme/shop#5",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--allowed-signers",
        allowedSignersPath,
        "--bundle",
        bundlesDir,
        "--json",
      ],
      ciRuntime(REVIEWER, "2026-12-17T10:00:00Z", 900),
    );
    assert.equal(collected.code, 0, collected.stderr);

    // Verify ledger recorded CI-verified attestation on the bundle item
    const brief = JSON.parse(collected.stdout) as AgentBrief;
    const obId = brief.required.obligations[0]!.id;
    const { ledger } = latestAssessment(tenantDir, obId);
    const collectedBundleEntry = (ledger.entries as unknown as readonly TypedEntry[]).find(
      (e): e is TypedEntry<"evidence"> =>
        e.kind === "evidence" && e.id === "bundle-verify-ci-001",
    );
    assert.ok(collectedBundleEntry, "expected collected evidence bundle entry");
    assert.equal(collectedBundleEntry.attestation?.status, "verified");
    assert.equal(collectedBundleEntry.attestation?.verifiedBy, "ci");
    assert.equal(collectedBundleEntry.attestation?.principal, "bob-reviewer");

    // Link the CI-verified bundle to the obligation and confirm provenance upgrades to `established`
    // while `sufficiency` stays `unknown` (Hard Invariants #1 and #4)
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
        "bundle-verify-ci-001",
        "--obligation",
        obId,
        "--json",
      ],
      ciRuntime(REVIEWER, "2026-12-17T10:05:00Z", 920),
    );
    assert.equal(linked.code, 0, linked.stderr);
    const afterLinkAssess = latestAssessment(tenantDir, obId).assess;
    assert.equal(afterLinkAssess.dimensions.provenance.value, "established");
    assert.equal(afterLinkAssess.dimensions.sufficiency.value, "unknown");

    // 2. Author-signed judgment in CI still fails independence (never `human-confirmed-in-scope`)
    const authorCiJudge = await runCli(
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
        "--sign",
        "--signing-key",
        reviewerKey,
        "--allowed-signers",
        allowedSignersPath,
        "--obligation",
        obId,
        "--value",
        "human-confirmed-in-scope",
        "--scope",
        "Author signed own PR under CI context",
        "--reason",
        "Must still fail independence",
        "--evidence",
        "bundle-verify-ci-001",
        "--covers-whole-criterion",
        "--json",
      ],
      ciRuntime(AUTHOR, "2026-12-17T10:06:00Z", 940),
    );
    assert.equal(authorCiJudge.code, 0, authorCiJudge.stderr);
    assert.match(authorCiJudge.stderr, /PR author.*does not count/i);
    const afterAuthorAssess = latestAssessment(tenantDir, obId).assess;
    assert.notEqual(afterAuthorAssess.dimensions.sufficiency.value, "human-confirmed-in-scope");

    // 3. Unsigned bundle in CI stays `claimed` (never upgrades to `established`)
    const unsignedTenant = join(dir, "ci-unsigned-tenant");
    const unsignedBundle = makeBundle("verify-ci-unsigned");
    writeFileSync(join(unsignedRunDir, "bundle.json"), JSON.stringify(unsignedBundle, null, 2));
    const collectUnsigned = await runCli(
      [
        "collect",
        "acme/shop#5",
        "--tenant",
        unsignedTenant,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--allowed-signers",
        allowedSignersPath,
        "--bundle",
        unsignedRunDir,
        "--json",
      ],
      ciRuntime(REVIEWER, "2026-12-17T10:10:00Z", 960),
    );
    assert.equal(collectUnsigned.code, 0, collectUnsigned.stderr);
    const unsignedObId = (JSON.parse(collectUnsigned.stdout) as AgentBrief).required.obligations[0]!.id;
    const linkedUnsigned = await runCli(
      [
        "link",
        "acme/shop#5",
        "--tenant",
        unsignedTenant,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--run-by",
        "person",
        "--evidence",
        "bundle-verify-ci-unsigned",
        "--obligation",
        unsignedObId,
        "--json",
      ],
      ciRuntime(REVIEWER, "2026-12-17T10:11:00Z", 970),
    );
    assert.equal(linkedUnsigned.code, 0, linkedUnsigned.stderr);
    assert.equal(latestAssessment(unsignedTenant, unsignedObId).assess.dimensions.provenance.value, "claimed");

    // 4. Bundle signed by an unauthorized key fails closed under CI `--allowed-signers`
    const unauthTenant = join(dir, "ci-unauth-tenant");
    const unauthBundle = makeBundle("verify-ci-unauth");
    writeFileSync(join(unauthorizedRunDir, "bundle.json"), JSON.stringify(unauthBundle, null, 2));
    const unauthPayload = buildEvidenceSignaturePayload(
      unauthBundle,
      "mallory",
      "2026-12-17T09:51:00Z",
    );
    writeDetachedSignatureFile(
      join(unauthorizedRunDir, "bundle.sig.json"),
      signPayloadWithSsh(unauthPayload, { signingKey: unauthorizedKey }),
    );
    const collectUnauth = await runCli(
      [
        "collect",
        "acme/shop#5",
        "--tenant",
        unauthTenant,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--allowed-signers",
        allowedSignersPath,
        "--bundle",
        unauthorizedRunDir,
        "--json",
      ],
      ciRuntime(REVIEWER, "2026-12-17T10:15:00Z", 980),
    );
    assert.equal(collectUnauth.code, 1);
    assert.match(collectUnauth.stderr, /failed verification against allowed_signers/i);

    // 5. Empty-string --allowed-signers "" and --bundle "" fail closed at argument parsing
    const emptyAllowed = await runCli(["collect", "acme/shop#5", "--allowed-signers", ""], ciRuntime(REVIEWER, "2026-12-17T10:16:00Z", 990));
    assert.equal(emptyAllowed.code, 2);
    assert.match(emptyAllowed.stderr, /--allowed-signers requires a non-empty/);

    const emptyBundle = await runCli(["collect", "acme/shop#5", "--bundle", ""], ciRuntime(REVIEWER, "2026-12-17T10:17:00Z", 995));
    assert.equal(emptyBundle.code, 2);
    assert.match(emptyBundle.stderr, /--bundle requires a non-empty/);
  });
});
