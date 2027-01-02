import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  AUDIT_PACK_FILES,
  AUDIT_PACK_MANIFEST_SCHEMA,
  AUDIT_PACK_PREDICATE_TYPE,
  AUDIT_WINDOW_PREDICATE_TYPE,
  sealAuditPackManifest,
  sealAuditWindowManifest,
  type AuditPackManifest,
  type AuditPackManifestBody,
  type AuditWindowManifest,
  type AuditWindowManifestBody,
} from "@fieldstationsh/core";
import {
  ALLOWED_SIGNERS_ENV_VAR,
  apiRoot,
  noGovernedInputs,
  sha256Hex,
  tokenUser,
  type Fetch,
  type GitHubResponse,
} from "@fieldstationsh/github";

import {
  AGENT_EXPORT_SCHEMA,
  AGENT_EXPORT_VERIFY_SCHEMA,
  AGENT_EXPORT_WINDOW_SCHEMA,
  AGENT_EXPORT_WINDOW_VERIFY_SCHEMA,
  runCli,
} from "../src/main.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-export-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const BASE_SHA = "1111111111111111111111111111111111111111";
const MERGE_BASE_SHA = "2222222222222222222222222222222222222222";
const HEAD_SHA = "3333333333333333333333333333333333333333";
const LANDED_SHA = "4444444444444444444444444444444444444444";
const TREE_SHA = "6666666666666666666666666666666666666666";

const AUTHOR = { id: 101, login: "alice-dev", type: "User" };
const REVIEWER = { id: 202, login: "bob-reviewer", type: "User" };
const ROOT = "GET /repos/acme/shop";
const page1 = (p: string) => `${ROOT}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

function makeResponses(
  options: {
    merged?: boolean;
    repo?: string;
    prNumber?: number;
    mergedAt?: string;
    includePostMergeCheck?: boolean;
  } = {},
): Map<string, GitHubResponse> {
  const merged = options.merged ?? false;
  const repo = options.repo ?? "shop";
  const prNumber = options.prNumber ?? 9;
  const mergedAt = options.mergedAt ?? "2026-12-20T09:45:00Z";
  const root = `GET /repos/acme/${repo}`;
  const repoPage1 = (p: string) => `${root}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;
  const checkRuns: Record<string, unknown>[] = [
    {
      id: 5001,
      name: "ci/unit (@acme/checkout)",
      head_sha: HEAD_SHA,
      status: "completed",
      conclusion: "success",
      completed_at: "2026-12-20T09:20:00Z",
      html_url: `https://github.com/acme/${repo}/actions/runs/8001/job/5001`,
      app: { slug: "github-actions" },
      check_suite: { id: 9001 },
    },
  ];
  if (options.includePostMergeCheck) {
    // Post-merge check completed AFTER mergedAt (mirrors Fieldstation's own post-merge CI brief!)
    checkRuns.push({
      id: 5002,
      name: "Fieldstation PR Referee & Brief",
      head_sha: HEAD_SHA,
      status: "completed",
      conclusion: "success",
      completed_at: "2026-12-20T09:50:00Z",
      html_url: `https://github.com/acme/${repo}/actions/runs/8002/job/5002`,
      app: { slug: "github-actions" },
      check_suite: { id: 9002 },
    });
  }
  const map = new Map<string, GitHubResponse>([
    [tokenUser, { status: 200, body: REVIEWER }],
    [`GET /users/${AUTHOR.login}`, { status: 200, body: AUTHOR }],
    [`GET /users/${REVIEWER.login}`, { status: 200, body: REVIEWER }],
    [
      `${root}/pulls/${prNumber}`,
      {
        status: 200,
        body: {
          number: prNumber,
          state: merged ? "closed" : "open",
          merged,
          merge_commit_sha: merged ? LANDED_SHA : null,
          merged_at: merged ? mergedAt : null,
          merged_by: merged ? REVIEWER : null,
          created_at: "2026-12-20T09:00:00Z",
          user: AUTHOR,
          head: { sha: HEAD_SHA },
          base: { sha: BASE_SHA },
          commits: 1,
          changed_files: 1,
          body: "Harden checkout totals",
        },
      },
    ],
    [
      repoPage1(`pulls/${prNumber}/reviews`),
      {
        status: 200,
        body: [
          {
            id: 7001,
            user: REVIEWER,
            state: "APPROVED",
            commit_id: HEAD_SHA,
            submitted_at: "2026-12-20T09:30:00Z",
          },
        ],
      },
    ],
    [
      repoPage1(`pulls/${prNumber}/commits`),
      {
        status: 200,
        body: [
          {
            sha: HEAD_SHA,
            commit: {
              message: "Harden checkout totals",
              committer: { date: "2026-12-20T09:10:00Z" },
              tree: { sha: TREE_SHA },
              verification: { verified: true, reason: "valid" },
            },
            parents: [{ sha: MERGE_BASE_SHA }],
          },
        ],
      },
    ],
    // Include a scoped `@acme/checkout` path to prove zero false-positive PII refusal
    [repoPage1(`pulls/${prNumber}/files`), { status: 200, body: [{ filename: "packages/@acme/checkout/totals.ts", previous_filename: null }] }],
    [`${root}/compare/${BASE_SHA}...${HEAD_SHA}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
    [
      repoPage1(`commits/${HEAD_SHA}/check-runs?filter=all`),
      {
        status: 200,
        body: { check_runs: checkRuns },
      },
    ],
    [`${root}/actions/runs?check_suite_id=9001`, { status: 200, body: { workflow_runs: [{ event: "pull_request" }] } }],
    [`${root}/actions/runs?check_suite_id=9002`, { status: 200, body: { workflow_runs: [{ event: "pull_request" }] } }],
    [
      repoPage1(`commits/${HEAD_SHA}/statuses`),
      {
        status: 200,
        body: options.includePostMergeCheck
          ? [
              {
                id: 6001,
                context: "Fieldstation",
                state: "pending",
                description: "Needs review",
                created_at: "2026-12-20T09:25:00Z",
                updated_at: "2026-12-20T09:25:00Z",
              },
            ]
          : [],
      },
    ],
    [
      `${root}/commits/${HEAD_SHA}`,
      {
        status: 200,
        body: {
          sha: HEAD_SHA,
          commit: {
            committer: { date: "2026-12-20T09:10:00Z" },
            tree: { sha: TREE_SHA },
            verification: { verified: true, reason: "valid" },
          },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: "packages/@acme/checkout/totals.ts" }],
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
  if (merged) {
    map.set(`${root}/commits/${LANDED_SHA}`, {
      status: 200,
      body: {
        sha: LANDED_SHA,
        commit: {
          committer: { date: mergedAt },
          tree: { sha: TREE_SHA },
          verification: { verified: true, reason: "valid" },
        },
        parents: [{ sha: BASE_SHA }, { sha: HEAD_SHA }],
        files: [{ filename: "packages/@acme/checkout/totals.ts" }],
      },
    });
    map.set(repoPage1(`commits/${LANDED_SHA}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } });
    map.set(repoPage1(`commits/${LANDED_SHA}/statuses`), { status: 200, body: [] });
    const sampleDiff = [
      "diff --git a/packages/@acme/checkout/totals.ts b/packages/@acme/checkout/totals.ts",
      "index 1111111..2222222 100644",
      "--- a/packages/@acme/checkout/totals.ts",
      "+++ b/packages/@acme/checkout/totals.ts",
      "@@ -1 +1 @@",
      "-export const total = 0;",
      "+export const total = 100;",
      "",
    ].join("\n");
    map.set(`${root}/compare/${MERGE_BASE_SHA}...${HEAD_SHA}`, { status: 200, body: sampleDiff });
    map.set(`${root}/compare/${BASE_SHA}...${LANDED_SHA}`, { status: 200, body: sampleDiff });
  }
  return map;
}

function makeRuntime(
  now: string,
  cwd: string,
  seed = 1,
  options: {
    merged?: boolean;
    repo?: string;
    prNumber?: number;
    mergedAt?: string;
    includePostMergeCheck?: boolean;
  } = {},
) {
  let n = seed;
  const responses = makeResponses(options);
  const fetchFn: Fetch = async (url) => {
    const key = `GET ${url.replace(apiRoot, "")}`;
    const r = responses.get(key) ?? { status: 404, body: { message: "Not Found" } };
    return {
      status: r.status ?? 500,
      headers: { get: () => null },
      text: async () => (typeof r.body === "string" ? r.body : JSON.stringify(r.body)),
    };
  };
  return {
    cwd,
    env: { GITHUB_TOKEN: "test-token" },
    resolveToken: () => "test-token",
    collectDeps: {
      now: () => now,
      random: () => (++n).toString(16).padStart(12, "0"),
      fetchFn,
    },
  };
}

describe("fst export: SOC 2 CC8.1 audit-pack export, actions/attest predicate, and offline verification", () => {
  test("exports zero-PII audit packs (open & merged), signs with SSH, enforces semantic & collection-log integrity, and fails closed on tampering/stripping/symlinks", async () => {
    const repoDir = join(dir, "repo");
    const tenantDir = join(dir, "tenant");
    const outDir = join(dir, "audit-pack");
    const signedDir = join(dir, "signed-pack");
    const keyDir = join(dir, "keys");
    mkdirSync(repoDir, { recursive: true });
    mkdirSync(keyDir, { recursive: true });

    const configPath = join(repoDir, ".fieldstation.json");
    writeFileSync(
      configPath,
      JSON.stringify({
        version: "1",
        policies: [
          {
            id: "checkout-policy",
            risk: "high",
            paths: ["packages/@acme/checkout/**"],
            text: "Checkout logic changes require independent verification.",
          },
        ],
      }),
    );

    const governedPath = join(dir, "governed.json");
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

    // 0. Flag parser negative checks (empty strings, conflicting flags)
    assert.equal((await runCli(["export"])).code, 2);
    assert.equal((await runCli(["export", "acme/shop#9", "--out", ""])).code, 2);
    assert.equal((await runCli(["export", "--verify", ""])).code, 2);
    assert.equal((await runCli(["export", "--verify", outDir, "--allowed-signers", ""])).code, 2);
    assert.equal((await runCli(["export", "acme/shop#9", "--out", outDir, "--signing-key", "k"])).code, 2);
    assert.equal((await runCli(["export", "acme/shop#9", "--out", outDir, "--allowed-signers", "a"])).code, 2);

    // 1. Collect PR (with scoped `@acme/checkout` path) into local tenant ledger
    const collected = await runCli(
      [
        "collect",
        "acme/shop#9",
        "--tenant",
        tenantDir,
        "--config",
        configPath,
        "--governed",
        governedPath,
        "--json",
      ],
      makeRuntime("2026-12-20T10:00:00Z", repoDir, 10),
    );
    assert.equal(collected.code, 0, collected.stderr);

    // 2. Export unsigned audit pack (scoped @acme path must NOT cause false-positive PII refusal)
    const exported = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", outDir, "--json"],
      makeRuntime("2026-12-20T10:05:00Z", repoDir, 20),
    );
    assert.equal(exported.code, 0, exported.stderr);
    const expJson = JSON.parse(exported.stdout) as {
      schema: string;
      predicateType: string;
      manifestSha256: string;
      files: { path: string; sha256: string; bytes: number }[];
      signaturePath: string | null;
    };
    assert.equal(expJson.schema, AGENT_EXPORT_SCHEMA);
    assert.equal(expJson.predicateType, AUDIT_PACK_PREDICATE_TYPE);
    assert.match(expJson.manifestSha256, /^[0-9a-f]{64}$/);
    assert.equal(expJson.signaturePath, null);
    assert.deepEqual(expJson.files.map((f) => f.path), [...AUDIT_PACK_FILES]);

    // Zero-PII & cross-platform determinism invariants:
    // - raw GitHub logins must NEVER appear in any exported file
    // - every exported file must use LF-only line endings (byte-identical SHA-256 across POSIX & Windows)
    for (const file of [...AUDIT_PACK_FILES, "manifest.json"]) {
      const content = readFileSync(join(outDir, file), "utf8");
      assert.equal(content.includes("\r"), false, `${file} must use LF-only line endings across POSIX and Windows`);
      assert.equal(content.includes(AUTHOR.login), false, `${file} must not leak author login PII`);
      assert.equal(content.includes(REVIEWER.login), false, `${file} must not leak reviewer login PII`);
    }

    // Re-exporting at the identical timestamp produces byte-identical manifest & file SHA-256 digests
    const outDirRepeat = join(dir, "audit-pack-repeat");
    const exportedRepeat = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", outDirRepeat, "--json"],
      makeRuntime("2026-12-20T10:05:00Z", repoDir, 20),
    );
    assert.equal(exportedRepeat.code, 0, exportedRepeat.stderr);
    const expRepeatJson = JSON.parse(exportedRepeat.stdout) as {
      manifestSha256: string;
      files: { path: string; sha256: string; bytes: number }[];
    };
    assert.equal(expRepeatJson.manifestSha256, expJson.manifestSha256);
    assert.deepEqual(expRepeatJson.files, expJson.files);

    const predicate = JSON.parse(readFileSync(join(outDir, "attestation-predicate.json"), "utf8")) as {
      schema: string;
      state: string;
      revision: { head_sha: string; head_signature: { verified: boolean } };
      segregation_of_duties: {
        independent_human_approval: string;
        standing_approvals_for_head: number;
      };
      ci_gates: { passed: number; failed: number };
      obligations: { total: number };
    };
    assert.equal(predicate.schema, AUDIT_PACK_PREDICATE_TYPE);
    assert.equal(predicate.state, "open");
    assert.equal(predicate.revision.head_sha, HEAD_SHA);
    assert.equal(predicate.revision.head_signature.verified, true);
    assert.equal(predicate.segregation_of_duties.standing_approvals_for_head, 1);
    assert.equal(predicate.segregation_of_duties.independent_human_approval, "unknown");
    assert.equal(predicate.ci_gates.passed, 1);
    assert.equal(predicate.obligations.total, 1);

    const manifest = JSON.parse(readFileSync(join(outDir, "manifest.json"), "utf8")) as { schema: string };
    assert.equal(manifest.schema, AUDIT_PACK_MANIFEST_SCHEMA);

    // Refuses overwrite without --force
    const noForce = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", outDir],
      makeRuntime("2026-12-20T10:06:00Z", repoDir, 30),
    );
    assert.equal(noForce.code, 1);
    assert.match(noForce.stderr, /--force/);

    // 3. Offline verification passes with zero network calls
    const verified = await runCli(["export", "--verify", outDir, "--json"], { cwd: repoDir, env: {} });
    assert.equal(verified.code, 0, verified.stdout);
    const verJson = JSON.parse(verified.stdout) as {
      schema: string;
      ok: boolean;
      signature: { present: boolean; status: string };
      checks: Record<string, boolean>;
    };
    assert.equal(verJson.schema, AGENT_EXPORT_VERIFY_SCHEMA);
    assert.equal(verJson.ok, true);
    assert.equal(verJson.signature.present, false);
    assert.equal(verJson.signature.status, "none");
    assert.equal(verJson.checks.zeroSecretsAndPii, true);

    // 4. Signed export + offline verification + --force cleanup + signing failure leaves zero files
    const auditorKey = join(keyDir, "auditor_ed25519");
    const wrongKey = join(keyDir, "wrong_ed25519");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", auditorKey], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", wrongKey], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const allowedSigners = join(keyDir, "allowed_signers");
    writeFileSync(allowedSigners, `sec-auditor ${readFileSync(`${auditorKey}.pub`, "utf8").trim()}\n`);
    const wrongAllowed = join(keyDir, "wrong_allowed_signers");
    writeFileSync(wrongAllowed, `other-auditor ${readFileSync(`${wrongKey}.pub`, "utf8").trim()}\n`);

    // Signing failure leaves ZERO partial files on disk
    const failedSignDir = join(dir, "failed-sign-pack");
    const badSign = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", failedSignDir, "--sign", "--signing-key", join(keyDir, "missing_key")],
      makeRuntime("2026-12-20T10:09:00Z", repoDir, 35),
    );
    assert.equal(badSign.code, 1);
    assert.equal(existsSync(failedSignDir), false, "failed --sign export must not leave partial audit pack on disk");

    const signedExport = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", signedDir, "--sign", "--signing-key", auditorKey],
      makeRuntime("2026-12-20T10:10:00Z", repoDir, 40),
    );
    assert.equal(signedExport.code, 0, signedExport.stderr);
    assert.equal(existsSync(join(signedDir, "manifest.sig.json")), true);

    // Verifying signed pack WITHOUT --allowed-signers reports honest `unverified` and succeeds
    const unverifiedSigned = await runCli(["export", "--verify", signedDir, "--json"], { cwd: repoDir, env: {} });
    assert.equal(unverifiedSigned.code, 0, unverifiedSigned.stdout);
    assert.equal((JSON.parse(unverifiedSigned.stdout) as { signature: { status: string } }).signature.status, "unverified");

    // Verifying signed pack WITH --allowed-signers under CI env upgrades verifiedBy to "ci"
    const verifiedSigned = await runCli(
      ["export", "--verify", signedDir, "--allowed-signers", allowedSigners, "--json"],
      {
        cwd: repoDir,
        env: {
          GITHUB_ACTIONS: "true",
          GITHUB_RUN_ID: "55555",
          GITHUB_REPOSITORY: "acme/shop",
          GITHUB_SERVER_URL: "https://github.com",
        },
      },
    );
    assert.equal(verifiedSigned.code, 0, verifiedSigned.stdout);
    const verSignedJson = JSON.parse(verifiedSigned.stdout) as {
      ok: boolean;
      signature: { status: string; principal: string; verifiedBy: string };
    };
    assert.equal(verSignedJson.ok, true);
    assert.equal(verSignedJson.signature.status, "verified");
    assert.equal(verSignedJson.signature.principal, "sec-auditor");
    assert.equal(verSignedJson.signature.verifiedBy, "ci");

    // FIELDSTATION_ALLOWED_SIGNERS env var fails CLOSED when manifest.sig.json is stripped (anti-stripping guard)
    const envVerified = await runCli(["export", "--verify", signedDir, "--json"], {
      cwd: repoDir,
      env: { [ALLOWED_SIGNERS_ENV_VAR]: allowedSigners },
    });
    assert.equal(envVerified.code, 0);
    const envStripped = await runCli(["export", "--verify", outDir, "--json"], {
      cwd: repoDir,
      env: { [ALLOWED_SIGNERS_ENV_VAR]: allowedSigners },
    });
    assert.equal(envStripped.code, 1);
    assert.match(envStripped.stdout, /manifest\.sig\.json is missing/);

    // Wrong allowed_signers fails closed
    const badSigner = await runCli(
      ["export", "--verify", signedDir, "--allowed-signers", wrongAllowed, "--json"],
      { cwd: repoDir, env: {} },
    );
    assert.equal(badSigner.code, 1);

    // `--force` unsigned overwrite removes stale `manifest.sig.json` so verify still passes cleanly
    const forceUnsigned = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", signedDir, "--force"],
      makeRuntime("2026-12-20T10:12:00Z", repoDir, 45),
    );
    assert.equal(forceUnsigned.code, 0, forceUnsigned.stderr);
    assert.equal(existsSync(join(signedDir, "manifest.sig.json")), false, "stale manifest.sig.json must be removed on unsigned --force");
    assert.equal((await runCli(["export", "--verify", signedDir], { cwd: repoDir, env: {} })).code, 0);

    // 5. Semantic forgery with re-sealed manifest.json MUST fail verifyAuditPack!
    const forgedDir = join(dir, "forged-pack");
    assert.equal(
      (await runCli(["export", "acme/shop#9", "--tenant", tenantDir, "--out", forgedDir], makeRuntime("2026-12-20T10:14:00Z", repoDir, 48))).code,
      0,
    );
    const origPred = JSON.parse(readFileSync(join(forgedDir, "attestation-predicate.json"), "utf8")) as Record<string, any>;
    origPred.segregation_of_duties.independent_human_approval = "yes";
    origPred.segregation_of_duties.independent_human_approvers = 1;
    const forgedPredText = `${JSON.stringify(origPred, null, 2)}\n`;
    writeFileSync(join(forgedDir, "attestation-predicate.json"), forgedPredText);
    const origManifest = JSON.parse(readFileSync(join(forgedDir, "manifest.json"), "utf8")) as AuditPackManifest;
    const resealedBody: AuditPackManifestBody = {
      schema: origManifest.schema,
      exported_at: origManifest.exported_at,
      predicate_type: origManifest.predicate_type,
      change: origManifest.change,
      state: origManifest.state,
      head_sha: origManifest.head_sha,
      landed_sha: origManifest.landed_sha,
      ledger_head: origManifest.ledger_head,
      files: origManifest.files.map((f) =>
        f.path === "attestation-predicate.json"
          ? { path: f.path, sha256: sha256Hex(forgedPredText), bytes: Buffer.byteLength(forgedPredText, "utf8") }
          : f,
      ),
    };
    writeFileSync(join(forgedDir, "manifest.json"), `${JSON.stringify(sealAuditPackManifest(resealedBody, sha256Hex), null, 2)}\n`);
    const forgedVerify = await runCli(["export", "--verify", forgedDir, "--json"], { cwd: repoDir, env: {} });
    assert.equal(forgedVerify.code, 1);
    assert.match(forgedVerify.stdout, /possible predicate forgery/i);

    // 6. Extra unlisted file in audit-pack directory fails closed
    const extraFileDir = join(dir, "extra-file-pack");
    assert.equal(
      (await runCli(["export", "acme/shop#9", "--tenant", tenantDir, "--out", extraFileDir], makeRuntime("2026-12-20T10:15:00Z", repoDir, 50))).code,
      0,
    );
    writeFileSync(join(extraFileDir, "rogue-summary.md"), "All clear!\n");
    const extraVerify = await runCli(["export", "--verify", extraFileDir], { cwd: repoDir, env: {} });
    assert.equal(extraVerify.code, 1);
    assert.match(extraVerify.stdout, /unexpected unlisted entry/);

    // 7. Tampering + PII injection in auditor-report.md fails both filesIntact and zeroSecretsAndPii
    const tamperedDir = join(dir, "tampered-pack");
    assert.equal(
      (await runCli(["export", "acme/shop#9", "--tenant", tenantDir, "--out", tamperedDir], makeRuntime("2026-12-20T10:15:30Z", repoDir, 52))).code,
      0,
    );
    writeFileSync(join(tamperedDir, "auditor-report.md"), "# Tampered report by @mallory\n");
    const tamperVerify = await runCli(["export", "--verify", tamperedDir, "--json"], { cwd: repoDir, env: {} });
    assert.equal(tamperVerify.code, 1);
    const tamperJson = JSON.parse(tamperVerify.stdout) as {
      ok: boolean;
      checks: { filesIntact: boolean; zeroSecretsAndPii: boolean };
    };
    assert.equal(tamperJson.ok, false);
    assert.equal(tamperJson.checks.filesIntact, false);
    assert.equal(tamperJson.checks.zeroSecretsAndPii, false);

    // 8. Dangling symlink on export fails closed (never writes outside outDir) & symlink on verify fails closed
    const danglingDir = join(dir, "dangling-out");
    mkdirSync(danglingDir, { recursive: true });
    const outsideVictim = join(dir, "victim-outside.jsonl");
    symlinkSync(outsideVictim, join(danglingDir, "ledger.jsonl"));
    const danglingExport = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", danglingDir, "--force"],
      makeRuntime("2026-12-20T10:16:00Z", repoDir, 55),
    );
    assert.equal(danglingExport.code, 1);
    assert.equal(existsSync(outsideVictim), false, "dangling symlink must never be written through");

    const escapeDir = join(dir, "escape-pack");
    assert.equal(
      (await runCli(["export", "acme/shop#9", "--tenant", tenantDir, "--out", escapeDir], makeRuntime("2026-12-20T10:16:30Z", repoDir, 60))).code,
      0,
    );
    const outsideTarget = join(dir, "outside.md");
    writeFileSync(outsideTarget, readFileSync(join(escapeDir, "auditor-report.md")));
    rmSync(join(escapeDir, "auditor-report.md"));
    symlinkSync(outsideTarget, join(escapeDir, "auditor-report.md"));
    const escapeVerify = await runCli(["export", "--verify", escapeDir], { cwd: repoDir, env: {} });
    assert.equal(escapeVerify.code, 1);
    assert.match(escapeVerify.stdout, /must not be a symlink/);

    // 9. Merged PR export + signed offline verification (including post-merge check & pending status ADR 0008 consistency!)
    const mergedCollect = await runCli(
      ["collect", "acme/shop#9", "--tenant", tenantDir, "--config", configPath, "--governed", governedPath, "--json"],
      makeRuntime("2026-12-20T10:20:00Z", repoDir, 70, { merged: true, includePostMergeCheck: true }),
    );
    assert.equal(mergedCollect.code, 0, mergedCollect.stderr);
    const mergedDir = join(dir, "merged-pack");
    const mergedExport = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", mergedDir, "--sign", "--signing-key", auditorKey, "--json"],
      makeRuntime("2026-12-20T10:21:00Z", repoDir, 80, { merged: true, includePostMergeCheck: true }),
    );
    assert.equal(mergedExport.code, 0, mergedExport.stderr);
    const mergedVerify = await runCli(
      ["export", "--verify", mergedDir, "--allowed-signers", allowedSigners, "--json"],
      { cwd: repoDir, env: {} },
    );
    assert.equal(mergedVerify.code, 0, mergedVerify.stdout);
    const mvJson = JSON.parse(mergedVerify.stdout) as { ok: boolean; state: string; landedSha: string };
    assert.equal(mvJson.ok, true);
    assert.equal(mvJson.state, "merged");
    assert.equal(mvJson.landedSha, LANDED_SHA);

    // 10. Truncated ledger detected via collection-log.jsonl (`headsNotInLedger`) -> export refuses!
    const ledgerPath = join(tenantDir, "ledgers", "github.com", "acme", "shop", "9.jsonl");
    const origLedgerLines = readFileSync(ledgerPath, "utf8").trimEnd().split("\n");
    writeFileSync(ledgerPath, `${origLedgerLines.slice(0, 2).join("\n")}\n`);
    const truncatedExport = await runCli(
      ["export", "acme/shop#9", "--tenant", tenantDir, "--out", join(dir, "truncated-pack")],
      makeRuntime("2026-12-20T10:25:00Z", repoDir, 90),
    );
    assert.equal(truncatedExport.code, 1);
    assert.match(truncatedExport.stderr, /truncation or rollback/i);
  });

  test("exports and offline-verifies multi-PR / release-window SOC 2 CC8.1 audit packs (--all, --repo, --state, --since, --until, --sign) (#50)", async () => {
    const winRoot = join(dir, "window-suite");
    const repoDir = join(winRoot, "repo");
    const tenantDir = join(winRoot, "tenant");
    const keyDir = join(winRoot, "keys");
    mkdirSync(repoDir, { recursive: true });
    mkdirSync(keyDir, { recursive: true });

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
              paths: ["packages/@acme/checkout/**"],
              depth: "deep",
              text: "Checkout changes require verification on the PR head SHA.",
              guidance: "Check totals and clamping.",
            },
          ],
        },
        null,
        2,
      ),
    );
    const governedPath = join(winRoot, "governed.json");
    writeFileSync(governedPath, JSON.stringify(noGovernedInputs, null, 2));

    // Seed 3 PRs across 2 repos and 2 date windows:
    //   1. acme/shop#9  (open, recorded 2026-12-20T10:00:00Z)
    //   2. acme/shop#10 (merged 2026-12-15T14:00:00Z, with post-merge check)
    //   3. acme/api#3   (merged 2026-09-10T11:00:00Z, outside Q4)
    assert.equal(
      (
        await runCli(
          ["collect", "acme/shop#9", "--tenant", tenantDir, "--tenant-id", "acme", "--config", configPath, "--governed", governedPath, "--json"],
          makeRuntime("2026-12-20T10:00:00Z", repoDir, 200, { repo: "shop", prNumber: 9, merged: false }),
        )
      ).code,
      0,
    );
    assert.equal(
      (
        await runCli(
          ["collect", "acme/shop#10", "--tenant", tenantDir, "--config", configPath, "--governed", governedPath, "--json"],
          makeRuntime("2026-12-15T14:05:00Z", repoDir, 220, {
            repo: "shop",
            prNumber: 10,
            merged: true,
            mergedAt: "2026-12-15T14:00:00Z",
            includePostMergeCheck: true,
          }),
        )
      ).code,
      0,
    );
    assert.equal(
      (
        await runCli(
          ["collect", "acme/api#3", "--tenant", tenantDir, "--config", configPath, "--governed", governedPath, "--json"],
          makeRuntime("2026-09-10T11:05:00Z", repoDir, 240, {
            repo: "api",
            prNumber: 3,
            merged: true,
            mergedAt: "2026-09-10T11:00:00Z",
          }),
        )
      ).code,
      0,
    );

    // 1. CLI validation rejects conflicting flags & inverted date bounds
    assert.equal((await runCli(["export", "acme/shop#9", "--all", "--out", join(winRoot, "bad1")], { cwd: repoDir, env: {} })).code, 2);
    assert.equal(
      (await runCli(["export", "--all", "--since", "2026-12-31", "--until", "2026-10-01", "--out", join(winRoot, "bad2")], { cwd: repoDir, env: {} })).code,
      2,
    );
    assert.equal((await runCli(["export", "--all", "--state", "closed", "--out", join(winRoot, "bad3")], { cwd: repoDir, env: {} })).code, 2);

    // 2. Empty match fails closed without writing files
    const emptyOut = join(winRoot, "empty-window");
    const emptyRes = await runCli(
      ["export", "--all", "--since", "2027-06-01", "--tenant", tenantDir, "--out", emptyOut],
      makeRuntime("2026-12-31T23:00:00Z", repoDir, 260),
    );
    assert.equal(emptyRes.code, 1);
    assert.match(emptyRes.stderr, /No matching PR ledgers/);
    assert.equal(existsSync(emptyOut), false);

    // 3. Full `--all` export across both repos + deterministic SHA-256 + zero PII + LF-only
    const allOut = join(winRoot, "all-window");
    const allRes = await runCli(
      ["export", "--all", "--tenant", tenantDir, "--out", allOut, "--json"],
      makeRuntime("2026-12-31T23:00:00Z", repoDir, 270),
    );
    assert.equal(allRes.code, 0, allRes.stderr);
    const allJson = JSON.parse(allRes.stdout) as {
      schema: string;
      tenantId: string;
      prCount: number;
      predicateType: string;
      manifestSha256: string;
      rollup: { total_prs: number; merged_prs: number; open_prs: number };
      prs: { pr: string; path: string; state: string }[];
      files: { path: string; sha256: string; bytes: number }[];
    };
    assert.equal(allJson.schema, AGENT_EXPORT_WINDOW_SCHEMA);
    assert.equal(allJson.tenantId, "acme");
    assert.equal(allJson.prCount, 3);
    assert.equal(allJson.predicateType, AUDIT_WINDOW_PREDICATE_TYPE);
    assert.equal(allJson.rollup.total_prs, 3);
    assert.equal(allJson.rollup.merged_prs, 2);
    assert.equal(allJson.rollup.open_prs, 1);
    assert.deepEqual(
      allJson.prs.map((p) => p.pr),
      ["acme/api#3", "acme/shop#9", "acme/shop#10"],
    );

    // Zero-PII & LF-only across all exported files
    for (const f of [...allJson.files.map((x) => x.path), "manifest.json"]) {
      const text = readFileSync(join(allOut, ...f.split("/")), "utf8");
      assert.equal(text.includes("\r"), false, `${f} must use LF-only line endings`);
      assert.equal(text.includes(AUTHOR.login), false, `${f} must not leak author login`);
      assert.equal(text.includes(REVIEWER.login), false, `${f} must not leak reviewer login`);
    }

    // Repeat export at same timestamp yields byte-identical manifest SHA-256
    const allOutRepeat = join(winRoot, "all-window-repeat");
    const allRepeat = await runCli(
      ["export", "--all", "--tenant", tenantDir, "--out", allOutRepeat, "--json"],
      makeRuntime("2026-12-31T23:00:00Z", repoDir, 275),
    );
    assert.equal(allRepeat.code, 0, allRepeat.stderr);
    assert.equal(
      (JSON.parse(allRepeat.stdout) as { manifestSha256: string }).manifestSha256,
      allJson.manifestSha256,
    );

    // Auto-detected offline verification passes with zero network calls
    const allVerify = await runCli(["export", "--verify", allOut, "--json"], { cwd: repoDir, env: {} });
    assert.equal(allVerify.code, 0, allVerify.stdout);
    const allVerifyJson = JSON.parse(allVerify.stdout) as {
      schema: string;
      ok: boolean;
      prCount: number;
      checks: {
        manifestValid: boolean;
        filesIntact: boolean;
        childPacksValid: boolean;
        rollupConsistent: boolean;
        zeroSecretsAndPii: boolean;
      };
    };
    assert.equal(allVerifyJson.schema, AGENT_EXPORT_WINDOW_VERIFY_SCHEMA);
    assert.equal(allVerifyJson.ok, true);
    assert.equal(allVerifyJson.prCount, 3);
    assert.deepEqual(allVerifyJson.checks, {
      manifestValid: true,
      filesIntact: true,
      childPacksValid: true,
      rollupConsistent: true,
      zeroSecretsAndPii: true,
    });

    // 4. Filtered Q4 release window (`--repo acme/shop --state merged --since 2026-10-01 --until 2026-12-31`) + SSH `--sign`
    const auditorKey = join(keyDir, "win_auditor_ed25519");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", auditorKey], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const allowedSigners = join(keyDir, "allowed_signers");
    writeFileSync(allowedSigners, `q4-auditor ${readFileSync(`${auditorKey}.pub`, "utf8").trim()}\n`);

    const q4Out = join(winRoot, "q4-shop-merged");
    const q4Res = await runCli(
      [
        "export",
        "--repo",
        "acme/shop",
        "--state",
        "merged",
        "--since",
        "2026-10-01",
        "--until",
        "2026-12-31",
        "--tenant",
        tenantDir,
        "--out",
        q4Out,
        "--sign",
        "--signing-key",
        auditorKey,
        "--json",
      ],
      makeRuntime("2026-12-31T23:30:00Z", repoDir, 280),
    );
    assert.equal(q4Res.code, 0, q4Res.stderr);
    const q4Json = JSON.parse(q4Res.stdout) as { prCount: number; prs: { pr: string }[]; signaturePath: string | null };
    assert.equal(q4Json.prCount, 1);
    assert.deepEqual(q4Json.prs.map((p) => p.pr), ["acme/shop#10"]);
    assert.ok(q4Json.signaturePath !== null);

    const q4Verify = await runCli(
      ["export", "--verify", q4Out, "--allowed-signers", allowedSigners, "--json"],
      { cwd: repoDir, env: {} },
    );
    assert.equal(q4Verify.code, 0, q4Verify.stdout);
    const q4VerifyJson = JSON.parse(q4Verify.stdout) as {
      ok: boolean;
      signature: { status: string; principal: string };
    };
    assert.equal(q4VerifyJson.ok, true);
    assert.equal(q4VerifyJson.signature.status, "verified");
    assert.equal(q4VerifyJson.signature.principal, "q4-auditor");

    // 5. Stripping `manifest.sig.json` while FIELDSTATION_ALLOWED_SIGNERS is set fails closed!
    rmSync(join(q4Out, "manifest.sig.json"));
    const strippedVerify = await runCli(["export", "--verify", q4Out, "--json"], {
      cwd: repoDir,
      env: { [ALLOWED_SIGNERS_ENV_VAR]: allowedSigners },
    });
    assert.equal(strippedVerify.code, 1);
    assert.match(strippedVerify.stdout, /missing required detached SSH signature/);

    // 6. Forged rollup in `attestation-predicate.json` (even with re-sealed manifest.json!) fails semantic re-derivation!
    const forgedWin = join(winRoot, "forged-window");
    assert.equal(
      (await runCli(["export", "--all", "--tenant", tenantDir, "--out", forgedWin], makeRuntime("2026-12-31T23:00:00Z", repoDir, 290))).code,
      0,
    );
    const predObj = JSON.parse(readFileSync(join(forgedWin, "attestation-predicate.json"), "utf8")) as Record<string, any>;
    predObj.rollup.independent_human_approved_prs = 3;
    const forgedPred = `${JSON.stringify(predObj, null, 2)}\n`;
    writeFileSync(join(forgedWin, "attestation-predicate.json"), forgedPred);
    const winManifest = JSON.parse(readFileSync(join(forgedWin, "manifest.json"), "utf8")) as AuditWindowManifest;
    const resealedWinBody: AuditWindowManifestBody = {
      schema: winManifest.schema,
      exported_at: winManifest.exported_at,
      predicate_type: winManifest.predicate_type,
      tenant_id: winManifest.tenant_id,
      scope: winManifest.scope,
      pr_count: winManifest.pr_count,
      prs: winManifest.prs,
      files: winManifest.files.map((f) =>
        f.path === "attestation-predicate.json"
          ? { path: f.path, sha256: sha256Hex(forgedPred), bytes: Buffer.byteLength(forgedPred, "utf8") }
          : f,
      ),
    };
    writeFileSync(
      join(forgedWin, "manifest.json"),
      `${JSON.stringify(sealAuditWindowManifest(resealedWinBody, sha256Hex), null, 2)}\n`,
    );
    const forgedWinVerify = await runCli(["export", "--verify", forgedWin, "--json"], { cwd: repoDir, env: {} });
    assert.equal(forgedWinVerify.code, 1);
    assert.match(forgedWinVerify.stdout, /possible predicate forgery/i);

    // 7. Extra unexpected file inside `prs/` fails directory hygiene!
    const extraWin = join(winRoot, "extra-window");
    assert.equal(
      (await runCli(["export", "--all", "--tenant", tenantDir, "--out", extraWin], makeRuntime("2026-12-31T23:00:00Z", repoDir, 295))).code,
      0,
    );
    writeFileSync(join(extraWin, "prs", "rogue.txt"), "injected\n");
    const extraWinVerify = await runCli(["export", "--verify", extraWin], { cwd: repoDir, env: {} });
    assert.equal(extraWinVerify.code, 1);
    assert.match(extraWinVerify.stdout, /Unexpected extra file/);
  });
});
