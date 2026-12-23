import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
} from "@fieldstationsh/core";
import {
  apiRoot,
  openTenant,
  sha256Hex,
  tokenUser,
  type Fetch,
  type GitHubResponse,
  type PublishFetch,
} from "@fieldstationsh/github";
import { REPLAY_MANIFEST_SCHEMA, buildRunNotes } from "@fieldstationsh/verifier";

import { runCli } from "../src/main.ts";
import { AGENT_TRIAGE_SCHEMA, type TriageRuntime } from "../src/triage-command.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-triage-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const HEAD_SHA = "c".repeat(40);

describe("fst triage CLI: ephemeral localhost review page and bundle re-sealing", () => {
  test("starts ephemeral server, records human decision, re-seals bundle, and exits automatically on Finish", async () => {
    const tenantDir = join(dir, "tenant");
    openTenant(tenantDir, "acme");
    const runDir = join(tenantDir, "runs", "verify-triage-1");
    mkdirSync(join(runDir, "captures"), { recursive: true });

    const pngBytes = "triage-png-bytes";
    const pngHash = sha256Hex(pngBytes);
    writeFileSync(join(runDir, "captures", "01-view.png"), pngBytes);

    const bundle = sealEvidenceBundle(
      {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: "2026-12-18T10:00:00Z",
        change: {
          host: "github.com",
          repo: "acme/shop",
          pr: 9,
          head_sha: HEAD_SHA,
          checked_sha: HEAD_SHA,
          build_state: "known",
          pr_head_served: true,
        },
        run: {
          id: "verify-triage-1",
          kind: "review",
          follows: null,
          started_at: "2026-12-18T09:58:00Z",
          ended_at: "2026-12-18T10:00:00Z",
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
          initiated_by: { actor_id: "act-123456789abc", github_login_hash: null, is_pr_author: null },
        },
        risk_and_scope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
        checks: [
          {
            id: "chk-1",
            text_hash: sha256Hex("Check"),
            source: "ticket",
            outcome: "passed",
            basis: "seen",
            evidence_hashes: [pngHash],
          },
        ],
        limits: [],
        findings: [
          {
            id: "fnd-1",
            title_hash: sha256Hex("Button overlaps total on narrow viewport"),
            check_id: "chk-1",
            basis: "seen",
            withdrawn_by_agent: false,
            evidence_hashes: [pngHash],
            retests: [],
            human_decision: null,
          },
        ],
        human_post: null,
      },
      sha256Hex,
      true,
    );
    writeFileSync(join(runDir, "bundle.json"), JSON.stringify(bundle, null, 2));
    writeFileSync(
      join(runDir, "notes.json"),
      JSON.stringify(
        buildRunNotes({
          runId: "verify-triage-1",
          checks: [{ id: "chk-1", text: "Check", reason: "Observed layout" }],
          limits: [],
          findings: [
            {
              id: "fnd-1",
              title: "Button overlaps total on narrow viewport",
              summary: "At 375px width the checkout button overlaps the price.",
              check_id: "chk-1",
              evidence_hashes: [pngHash],
            },
          ],
        }),
      ),
    );
    writeFileSync(
      join(runDir, "replay.json"),
      JSON.stringify({
        schema: REPLAY_MANIFEST_SCHEMA,
        run_id: "verify-triage-1",
        redaction_enforced: true,
        frames: [
          { seq: 1, at: "2026-12-18T09:59:00Z", action: "screenshot", url: "https://staging.example.com/", target: null, detail: "narrow", build_sha: HEAD_SHA, build_state: "known", capture_sha256: pngHash, withheld_reason: null },
        ],
      }),
    );

    const res = await runCli(
      ["triage", "verify-triage-1", "--tenant", tenantDir, "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer" },
        verifyRuntime: {
          now: () => "2026-12-18T10:15:00Z",
          onServerReady: async (handle) => {
            const page = await fetch(handle.url);
            assert.equal(page.status, 200);
            const html = await page.text();
            assert.match(html, /Button overlaps total on narrow viewport/);
            assert.match(html, /At 375px width the checkout button overlaps the price/);
            assert.match(
              html,
              /fst collect acme\/shop#9 --bundle .* &amp;&amp; fst publish acme\/shop#9 --run-by person --confirm --run verify-triage-1/,
            );
            const save = await fetch(`${handle.origin}/api/decision`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                "x-fieldstation-token": handle.token,
              },
              body: JSON.stringify({
                decisions: [
                  { findingId: "fnd-1", validity: "confirmed", severity: "medium", plan: "fix", dismissalReason: null },
                ],
              }),
            });
            assert.equal(save.status, 200);
            const fin = await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                "x-fieldstation-token": handle.token,
              },
              body: "{}",
            });
            assert.equal(fin.status, 200);
          },
        } satisfies TriageRuntime,
      },
    );

    assert.equal(res.code, 0, res.stderr);
    const out = JSON.parse(res.stdout) as {
      schema: string;
      runId: string;
      decisionsUpdated: number;
      finishedBy: string;
      grade: { claim: string; sufficiency: string };
      bundlePath: string;
    };
    assert.equal(out.schema, AGENT_TRIAGE_SCHEMA);
    assert.equal(out.runId, "verify-triage-1");
    assert.equal(out.decisionsUpdated, 1);
    assert.equal(out.finishedBy, "user");
    assert.equal(out.grade.claim, "reported-failure");
    assert.equal(out.grade.sufficiency, "unknown");

    const disk = JSON.parse(readFileSync(out.bundlePath, "utf8")) as VerificationEvidenceBundle;
    assert.deepEqual(validateEvidenceBundle(disk, sha256Hex), []);

    // Also works without tenant.json (when verify ran without --ingest) and with 0-frame replay.json
    const bareTenant = join(dir, "bare-tenant");
    const bareRunDir = join(bareTenant, "runs", "verify-bare");
    mkdirSync(join(bareRunDir, "captures"), { recursive: true });
    writeFileSync(join(bareRunDir, "captures", "01-view.png"), pngBytes);
    const { integrity: _dropI, ...bBody } = bundle;
    const bareBundle = sealEvidenceBundle(
      { ...bBody, run: { ...bBody.run, id: "verify-bare" } },
      sha256Hex,
      true,
    );
    writeFileSync(join(bareRunDir, "bundle.json"), JSON.stringify(bareBundle));
    writeFileSync(
      join(bareRunDir, "replay.json"),
      JSON.stringify({ schema: REPLAY_MANIFEST_SCHEMA, run_id: "verify-bare", redaction_enforced: true, frames: [] }),
    );
    const bareRes = await runCli(
      ["triage", "verify-bare", "--tenant", bareTenant, "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer" },
        verifyRuntime: {
          onServerReady: async (handle) => {
            const html = await (await fetch(handle.url)).text();
            assert.match(html, new RegExp(pngHash.slice(0, 12)));
            await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: "{}",
            });
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(bareRes.code, 0, bareRes.stderr);
  });

  test("one-click Post to GitHub ingests + publishes with human confirmation, excludes withheld/notes.json, and handles stale/missing-auth/failure", async () => {
    const BASE_SHA = "1".repeat(40);
    const MERGE_BASE_SHA = "2".repeat(40);
    const TREE_SHA = "6".repeat(40);
    const AUTHOR = { id: 101, login: "alice-dev", type: "User" };
    const ROOT = "GET /repos/acme/shop";
    const page1 = (p: string) => `${ROOT}/${p}${p.includes("?") ? "&" : "?"}per_page=100&page=1`;

    let liveHeadSha = HEAD_SHA;
    const makeFetchFn = (): Fetch => {
      return async (url) => {
        const req = `GET ${url.slice(apiRoot.length)}`;
        const responses = new Map<string, GitHubResponse>([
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
                created_at: "2026-12-18T09:00:00Z",
                user: AUTHOR,
                head: { sha: liveHeadSha },
                base: { sha: BASE_SHA },
                commits: 1,
                changed_files: 1,
                body: "Checkout update",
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
                  sha: liveHeadSha,
                  commit: { message: "Update", committer: { date: "2026-12-18T09:10:00Z" }, tree: { sha: TREE_SHA } },
                  parents: [{ sha: MERGE_BASE_SHA }],
                },
              ],
            },
          ],
          [page1("pulls/9/files"), { status: 200, body: [{ filename: "src/checkout.ts", previous_filename: null }] }],
          [`${ROOT}/compare/${BASE_SHA}...${liveHeadSha}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
          [page1(`commits/${liveHeadSha}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } }],
          [page1(`commits/${liveHeadSha}/statuses`), { status: 200, body: [] }],
          [
            `${ROOT}/commits/${liveHeadSha}`,
            {
              status: 200,
              body: {
                sha: liveHeadSha,
                commit: { committer: { date: "2026-12-18T09:10:00Z" }, tree: { sha: TREE_SHA } },
                parents: [{ sha: MERGE_BASE_SHA }],
                files: [{ filename: "src/checkout.ts" }],
              },
            },
          ],
          [
            `${ROOT}/commits/${MERGE_BASE_SHA}`,
            {
              status: 200,
              body: {
                sha: MERGE_BASE_SHA,
                commit: { committer: { date: "2026-12-17T09:00:00Z" }, tree: { sha: TREE_SHA } },
                parents: [],
                files: [],
              },
            },
          ],
        ]);
        const r = responses.get(req) ?? { status: 404, body: { message: "Not Found" } };
        return { status: r.status ?? 500, headers: { get: () => null }, text: async () => JSON.stringify(r.body) };
      };
    };

    const makeRunFixture = (tenantDir: string, runId: string, opts: { checkedSha?: string; prHeadServed?: boolean } = {}) => {
      const checkedSha = opts.checkedSha ?? HEAD_SHA;
      const prHeadServed = opts.prHeadServed ?? true;
      const runDir = join(tenantDir, "runs", runId);
      mkdirSync(join(runDir, "captures"), { recursive: true });
      const cleanBytes = `clean-png-${runId}`;
      const withheldBytes = `withheld-secret-${runId}`;
      const cleanHash = sha256Hex(cleanBytes);
      const withheldHash = sha256Hex(withheldBytes);
      writeFileSync(join(runDir, "captures", "01-clean.png"), cleanBytes);
      writeFileSync(join(runDir, "captures", "02-secret.png"), withheldBytes);

      const bundle = sealEvidenceBundle(
        {
          schema: EVIDENCE_BUNDLE_SCHEMA,
          exported_at: "2026-12-18T10:00:00Z",
          change: {
            host: "github.com",
            repo: "acme/shop",
            pr: 9,
            head_sha: HEAD_SHA,
            checked_sha: checkedSha,
            build_state: "known",
            pr_head_served: prHeadServed,
          },
          run: {
            id: runId,
            kind: "review",
            follows: null,
            started_at: "2026-12-18T09:58:00Z",
            ended_at: "2026-12-18T10:00:00Z",
            end: "completed",
            change_verified: prHeadServed ? true : null,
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
              text_hash: sha256Hex("Checkout works"),
              source: "ticket",
              outcome: "passed",
              basis: "seen",
              evidence_hashes: [cleanHash],
            },
          ],
          limits: [],
          findings: [
            {
              id: "fnd-1",
              title_hash: sha256Hex("Button overlaps total"),
              check_id: "chk-1",
              basis: "seen",
              withdrawn_by_agent: false,
              evidence_hashes: [cleanHash],
              retests: [],
              human_decision: null,
            },
          ],
          human_post: null,
        },
        sha256Hex,
        true,
      );
      writeFileSync(join(runDir, "bundle.json"), JSON.stringify(bundle, null, 2));
      writeFileSync(
        join(runDir, "notes.json"),
        JSON.stringify(
          buildRunNotes({
            runId,
            checks: [{ id: "chk-1", text: "Checkout works", reason: "Observed" }],
            limits: [],
            findings: [
              {
                id: "fnd-1",
                title: "Button overlaps total",
                summary: "Local private note summary.",
                check_id: "chk-1",
                evidence_hashes: [cleanHash],
              },
            ],
          }),
        ),
      );
      writeFileSync(
        join(runDir, "replay.json"),
        JSON.stringify({
          schema: REPLAY_MANIFEST_SCHEMA,
          run_id: runId,
          redaction_enforced: true,
          frames: [
            { seq: 1, at: "2026-12-18T09:59:00Z", action: "screenshot", url: "https://staging.example.com/", target: null, detail: "clean", build_sha: checkedSha, build_state: "known", capture_sha256: cleanHash, withheld_reason: null },
            { seq: 2, at: "2026-12-18T09:59:05Z", action: "screenshot", url: "https://staging.example.com/", target: null, detail: "secret", build_sha: checkedSha, build_state: "known", capture_sha256: withheldHash, withheld_reason: "displays session secret" },
          ],
        }),
      );
      return { bundle, runDir };
    };

    // 1. Success path: save decision -> confirm Post to GitHub -> collects + publishes with live links
    const pubTenant = join(dir, "pub-success-tenant");
    makeRunFixture(pubTenant, "verify-pub-ok");
    let seq = 0;
    const postedComments: string[] = [];
    const postedStatuses: { url: string; body: Record<string, unknown> }[] = [];
    let capturedGhArgs: readonly string[] = [];
    const publishFetch: PublishFetch = async (url, init) => {
      if (init.method === "GET" && url.includes("/comments")) return { status: 200, text: async () => "[]" };
      if (init.method === "POST" && url.endsWith("/comments")) {
        postedComments.push((JSON.parse(init.body!) as { body: string }).body);
        return {
          status: 201,
          text: async () => JSON.stringify({ id: 707, html_url: "https://github.com/acme/shop/pull/9#issuecomment-707" }),
        };
      }
      if (init.method === "POST" && url.includes("/statuses/")) {
        postedStatuses.push({ url, body: JSON.parse(init.body!) as Record<string, unknown> });
        return { status: 201, text: async () => "{}" };
      }
      return { status: 404, text: async () => "{}" };
    };

    let tokenResolutionCalls = 0;
    const fakeHelperPath = join(pubTenant, "runs", "verify-pub-ok", "bundle.json"); // existing file for non-destructive preview check
    const okRes = await runCli(
      ["triage", "verify-pub-ok", "--tenant", pubTenant, "--tenant-id", "acme", "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer", FIELDSTATION_GITHUB_TOKEN_HELPER: fakeHelperPath },
        resolveToken: () => {
          tokenResolutionCalls++;
          return "tok";
        },
        collectDeps: {
          now: () => "2026-12-18T10:20:00Z",
          random: () => (++seq).toString(16).padStart(12, "0"),
          fetchFn: makeFetchFn(),
        },
        publishFetch,
        execGh: (args) => {
          capturedGhArgs = args;
          return { status: 0, stdout: "https://github.com/acme/shop/pull/9/artifacts/88\n", stderr: "" };
        },
        verifyRuntime: {
          now: () => "2026-12-18T10:19:00Z",
          onServerReady: async (handle) => {
            const html = await (await fetch(handle.url)).text();
            assert.equal(tokenResolutionCalls, 0, "GET / must never invoke FIELDSTATION_GITHUB_TOKEN_HELPER");
            assert.match(html, /id="publish-open-btn" class="primary" type="button">Post to GitHub/);
            assert.match(html, /<dt>1\. Produced by<\/dt>/);
            assert.match(html, /id="pub-dlg-source"/);
            assert.match(html, /id="pub-dlg-surfaces"/);
            assert.match(html, /1 verified screenshot · 1 withheld excluded · notes\.json excluded · zero secrets \/ zero PII/);
            assert.match(html, /Will record this run in the local PR ledger first, then publish/);

            // Save a decision first (re-seals bundle.json)
            const saveRes = await fetch(`${handle.origin}/api/decision`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: JSON.stringify({
                decisions: [{ findingId: "fnd-1", validity: "confirmed", severity: "high", plan: "fix", dismissalReason: null }],
              }),
            });
            assert.equal(saveRes.status, 200);
            assert.equal(tokenResolutionCalls, 0, "POST /api/decision must never invoke FIELDSTATION_GITHUB_TOKEN_HELPER");
            const saved = (await saveRes.json()) as { bundleSha256: string; publishPreview: { statusState: string; eligible: boolean } };
            assert.equal(saved.publishPreview.eligible, true);
            assert.equal(saved.publishPreview.statusState, "failure");

            // Confirm publish in modal — resolves token ONCE across ingest + publish
            const pubRes = await fetch(`${handle.origin}/api/publish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: saved.bundleSha256 }),
            });
            assert.equal(pubRes.status, 200);
            assert.equal(tokenResolutionCalls, 1, "POST /api/publish must invoke token helper at most once");
            const pubJson = (await pubRes.json()) as {
              ok: boolean;
              published: {
                ingested: boolean;
                commitSha: string;
                commitStatus: { status: string; state: string };
                comment: { url: string };
                artifact: { status: string; url: string };
              };
            };
            assert.equal(pubJson.ok, true);
            assert.equal(pubJson.published.ingested, true);
            assert.equal(pubJson.published.commitSha, HEAD_SHA);
            assert.equal(pubJson.published.commitStatus.state, "failure");
            assert.equal(pubJson.published.comment.url, "https://github.com/acme/shop/pull/9#issuecomment-707");
            assert.equal(pubJson.published.artifact.status, "published");
            assert.equal(pubJson.published.artifact.url, "https://github.com/acme/shop/pull/9/artifacts/88");

            await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: "{}",
            });
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(okRes.code, 0, okRes.stderr);
    // Verify only clean screenshot attached — never withheld screenshot or notes.json
    assert.ok(capturedGhArgs.some((a) => a.includes("01-clean.png")));
    assert.equal(capturedGhArgs.some((a) => a.includes("02-secret.png")), false);
    assert.equal(capturedGhArgs.some((a) => a.includes("notes.json")), false);
    assert.equal(postedComments.length, 1);
    assert.match(postedComments[0]!, /Local behavioral verification \(`claimed`\)/);
    assert.equal(postedComments[0]!.includes("human-confirmed-in-scope"), false);
    assert.equal(postedStatuses.length, 1);
    assert.equal(postedStatuses[0]!.body.state, "failure");
    const okOut = JSON.parse(okRes.stdout) as { grade: { sufficiency: string }; published: { comment: { url: string } } | null };
    assert.equal(okOut.grade.sufficiency, "unknown");
    assert.equal(okOut.published?.comment.url, "https://github.com/acme/shop/pull/9#issuecomment-707");

    // 2. Clean degradation when GitHub auth is missing locally
    const noAuthTenant = join(dir, "pub-noauth-tenant");
    const { bundle: noAuthBundle } = makeRunFixture(noAuthTenant, "verify-noauth");
    const noAuthRes = await runCli(
      ["triage", "verify-noauth", "--tenant", noAuthTenant, "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer" },
        resolveToken: () => {
          throw new Error("GitHub token not found.");
        },
        verifyRuntime: {
          onServerReady: async (handle) => {
            const html = await (await fetch(handle.url)).text();
            assert.match(html, /id="publish-open-btn" class="primary" type="button" disabled/);
            assert.match(html, /GitHub authentication not found/);
            assert.match(html, /id="handoff-cmd"/);
            const refused = await fetch(`${handle.origin}/api/publish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: noAuthBundle.integrity.bundle_sha256 }),
            });
            assert.equal(refused.status, 400);
            await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: "{}",
            });
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(noAuthRes.code, 0, noAuthRes.stderr);

    // 3. Stale run (checked_sha !== head_sha) is refused identically to fst publish
    const staleTenant = join(dir, "pub-stale-tenant");
    const { bundle: staleBundle } = makeRunFixture(staleTenant, "verify-stale", {
      checkedSha: "9".repeat(40),
      prHeadServed: false,
    });
    const staleRes = await runCli(
      ["triage", "verify-stale", "--tenant", staleTenant, "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer", GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        verifyRuntime: {
          onServerReady: async (handle) => {
            const html = await (await fetch(handle.url)).text();
            assert.match(html, /id="publish-open-btn" class="primary" type="button" disabled/);
            assert.match(html, /did not confirm that PR head|not current head/);
            const refused = await fetch(`${handle.origin}/api/publish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: staleBundle.integrity.bundle_sha256 }),
            });
            assert.equal(refused.status, 400);
            await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: "{}",
            });
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(staleRes.code, 0, staleRes.stderr);

    // 4. Live GitHub PR head moved after run -> refuses publish, posts nothing to GitHub, and updates preview
    const movedTenant = join(dir, "pub-moved-tenant");
    const { bundle: movedBundle } = makeRunFixture(movedTenant, "verify-moved");
    liveHeadSha = "e".repeat(40);
    let movedPostCalls = 0;
    const movedPublishFetch: PublishFetch = async (_url, init) => {
      if (init.method === "POST" || init.method === "PATCH") movedPostCalls++;
      return { status: 500, text: async () => "{}" };
    };
    const movedRes = await runCli(
      ["triage", "verify-moved", "--tenant", movedTenant, "--tenant-id", "acme", "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer", GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        collectDeps: {
          now: () => "2026-12-18T10:30:00Z",
          random: () => (++seq).toString(16).padStart(12, "0"),
          fetchFn: makeFetchFn(),
        },
        publishFetch: movedPublishFetch,
        verifyRuntime: {
          onServerReady: async (handle) => {
            const pubRes = await fetch(`${handle.origin}/api/publish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: movedBundle.integrity.bundle_sha256 }),
            });
            assert.equal(pubRes.status, 400);
            const payload = (await pubRes.json()) as { error: string; publishPreview: { eligible: boolean } };
            assert.match(payload.error, /not current head/);
            assert.equal(payload.publishPreview.eligible, false);
            await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: "{}",
            });
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(movedRes.code, 0, movedRes.stderr);
    assert.equal(movedPostCalls, 0, "stale head failure must never post comments or statuses to GitHub");

    // 5. Graceful PR Artifact skip when `gh-pr-artifact` is unavailable (comment + commit status still publish)
    liveHeadSha = HEAD_SHA;
    const skipArtTenant = join(dir, "pub-skip-artifact-tenant");
    const { bundle: skipArtBundle } = makeRunFixture(skipArtTenant, "verify-skip-art");
    const skipArtRes = await runCli(
      ["triage", "verify-skip-art", "--tenant", skipArtTenant, "--tenant-id", "acme", "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer", GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        collectDeps: {
          now: () => "2026-12-18T10:35:00Z",
          random: () => (++seq).toString(16).padStart(12, "0"),
          fetchFn: makeFetchFn(),
        },
        publishFetch,
        execGh: () => ({ status: 1, stdout: "", stderr: 'unknown command "pr-artifact" for "gh"' }),
        verifyRuntime: {
          onServerReady: async (handle) => {
            const pubRes = await fetch(`${handle.origin}/api/publish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: skipArtBundle.integrity.bundle_sha256 }),
            });
            assert.equal(pubRes.status, 200);
            const payload = (await pubRes.json()) as {
              ok: boolean;
              published: { artifact: { status: string; reason?: string }; comment: { url: string }; notices: string[] };
            };
            assert.equal(payload.ok, true);
            assert.equal(payload.published.artifact.status, "skipped");
            assert.match(payload.published.artifact.reason ?? "", /gh-pr-artifact/);
            assert.equal(payload.published.comment.url, "https://github.com/acme/shop/pull/9#issuecomment-707");
            assert.ok(payload.published.notices.length >= 1);
            await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: "{}",
            });
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(skipArtRes.code, 0, skipArtRes.stderr);

    // 6. `fst triage --sign` writes `bundle.sig.json`, and `fst collect --bundle --allowed-signers` verifies it
    //    (local verification stays `claimed`; CI verification upgrades provenance to `established`; tampered sig refused)
    const signTenant = join(dir, "triage-sign-tenant");
    const { runDir: signRunDir } = makeRunFixture(signTenant, "verify-triage-sign");
    const signKeyPath = join(dir, "triage_ed25519");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", signKeyPath], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const signAllowedPath = join(dir, "triage_allowed_signers");
    writeFileSync(signAllowedPath, `qa-operator ${readFileSync(`${signKeyPath}.pub`, "utf8").trim()}\n`);

    const signedTriage = await runCli(
      ["triage", "verify-triage-sign", "--tenant", signTenant, "--tenant-id", "acme", "--sign", "--signing-key", signKeyPath, "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer", GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        verifyRuntime: {
          now: () => "2026-12-18T10:40:00Z",
          onServerReady: async (handle) => {
            await fetch(`${handle.origin}/api/finish`, {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
              body: "{}",
            });
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(signedTriage.code, 0, signedTriage.stderr);
    const signedTriageJson = JSON.parse(signedTriage.stdout) as {
      signature?: { path: string; keyFingerprint: string; payloadSha256: string };
    };
    assert.ok(signedTriageJson.signature !== undefined);
    assert.match(signedTriageJson.signature.keyFingerprint, /^SHA256:[A-Za-z0-9+/]{43}$/);
    const sigFilePath = join(signRunDir, "bundle.sig.json");
    assert.equal(existsSync(sigFilePath), true);

    // Local collect with --allowed-signers verifies signature as verifiedBy: "local" (stays claimed)
    const localCollect = await runCli(
      [
        "collect",
        "acme/shop#9",
        "--tenant",
        signTenant,
        "--tenant-id",
        "acme",
        "--bundle",
        join(signRunDir, "bundle.json"),
        "--allowed-signers",
        signAllowedPath,
        "--json",
      ],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        collectDeps: {
          now: () => "2026-12-18T10:41:00Z",
          random: () => (++seq).toString(16).padStart(12, "0"),
          fetchFn: makeFetchFn(),
        },
      },
    );
    assert.equal(localCollect.code, 0, localCollect.stderr);
    const localLedgerText = readFileSync(join(signTenant, "ledgers", "github.com", "acme", "shop", "9.jsonl"), "utf8");
    assert.match(localLedgerText, /"status":"verified"/);
    assert.match(localLedgerText, /"verifiedBy":"local"/);
    assert.match(localLedgerText, /"principal":"qa-operator"/);

    // Idempotent re-collect without --allowed-signers does not crash newSteps when attestation metadata differs
    const recollectNoSigners = await runCli(
      [
        "collect",
        "acme/shop#9",
        "--tenant",
        signTenant,
        "--tenant-id",
        "acme",
        "--bundle",
        join(signRunDir, "bundle.json"),
        "--json",
      ],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        collectDeps: {
          now: () => "2026-12-18T10:41:30Z",
          random: () => (++seq).toString(16).padStart(12, "0"),
          fetchFn: makeFetchFn(),
        },
      },
    );
    assert.equal(recollectNoSigners.code, 0, recollectNoSigners.stderr);

    // Aborting `fst triage --sign` via close() (Ctrl+C) does NOT write bundle.sig.json
    const abortTenant = join(dir, "triage-sign-abort-tenant");
    const { runDir: abortRunDir } = makeRunFixture(abortTenant, "verify-triage-abort");
    const abortedTriage = await runCli(
      ["triage", "verify-triage-abort", "--tenant", abortTenant, "--tenant-id", "acme", "--sign", "--signing-key", signKeyPath, "--no-open", "--json"],
      {
        cwd: dir,
        env: { USER: "reviewer", GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        verifyRuntime: {
          now: () => "2026-12-18T10:41:45Z",
          onServerReady: async (handle) => {
            await handle.close();
          },
        } satisfies TriageRuntime,
      },
    );
    assert.equal(abortedTriage.code, 0, abortedTriage.stderr);
    assert.equal(existsSync(join(abortRunDir, "bundle.sig.json")), false, "aborted triage must not sign bundle");

    // CI collect with GITHUB_ACTIONS=true verifies signature as verifiedBy: "ci"
    const ciTenant = join(dir, "triage-sign-ci-tenant");
    const ciCollect = await runCli(
      [
        "collect",
        "acme/shop#9",
        "--tenant",
        ciTenant,
        "--tenant-id",
        "acme",
        "--bundle",
        join(signRunDir, "bundle.json"),
        "--allowed-signers",
        signAllowedPath,
        "--json",
      ],
      {
        cwd: dir,
        env: {
          GITHUB_TOKEN: "tok",
          GITHUB_ACTIONS: "true",
          GITHUB_RUN_ID: "99999",
          GITHUB_REPOSITORY: "acme/shop",
        },
        resolveToken: () => "tok",
        collectDeps: {
          now: () => "2026-12-18T10:42:00Z",
          random: () => (++seq).toString(16).padStart(12, "0"),
          fetchFn: makeFetchFn(),
        },
      },
    );
    assert.equal(ciCollect.code, 0, ciCollect.stderr);
    const ciLedgerText = readFileSync(join(ciTenant, "ledgers", "github.com", "acme", "shop", "9.jsonl"), "utf8");
    assert.match(ciLedgerText, /"verifiedBy":"ci"/);

    // Tampered bundle.sig.json fails closed on collect
    const tamperedSig = JSON.parse(readFileSync(sigFilePath, "utf8")) as { ssh_signature: string };
    tamperedSig.ssh_signature = tamperedSig.ssh_signature.replace(/[A-Za-z0-9]/, (c) => (c === "A" ? "B" : "A"));
    writeFileSync(sigFilePath, `${JSON.stringify(tamperedSig)}\n`);
    const badCollect = await runCli(
      [
        "collect",
        "acme/shop#9",
        "--tenant",
        join(dir, "triage-sign-bad-tenant"),
        "--tenant-id",
        "acme",
        "--bundle",
        join(signRunDir, "bundle.json"),
        "--allowed-signers",
        signAllowedPath,
      ],
      {
        cwd: dir,
        env: { GITHUB_TOKEN: "tok" },
        resolveToken: () => "tok",
        collectDeps: {
          now: () => "2026-12-18T10:43:00Z",
          random: () => (++seq).toString(16).padStart(12, "0"),
          fetchFn: makeFetchFn(),
        },
      },
    );
    assert.equal(badCollect.code, 1);
    assert.match(badCollect.stderr, /failed verification|Invalid OpenSSH signature/);
  });
});
