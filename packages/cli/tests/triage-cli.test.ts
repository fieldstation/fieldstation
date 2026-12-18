import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
} from "@fieldstation/core";
import { openTenant, sha256Hex } from "@fieldstation/github";
import { REPLAY_MANIFEST_SCHEMA, buildRunNotes } from "@fieldstation/verifier";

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
});
