import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  gradeEvidenceBundle,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
} from "@fieldstationsh/core";

import {
  REPLAY_MANIFEST_SCHEMA,
  buildRunNotes,
  startTriageServer,
  type ReplayManifest,
} from "../src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-triage-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const HEAD_SHA = "a".repeat(40);

describe("ephemeral localhost human triage server (triage-server.ts)", () => {
  test("enforces token auth, CSRF origin, strict CSP, withheld capture refusal, and bundle re-sealing", async () => {
    const runDir = join(dir, "run-triage-1");
    mkdirSync(join(runDir, "captures"), { recursive: true });

    const cleanBytes = "clean-png-bytes-123";
    const secretBytes = "withheld-secret-png-bytes-999";
    const cleanHash = sha256(cleanBytes);
    const secretHash = sha256(secretBytes);
    const cleanPath = join(runDir, "captures", "01-clean.png");
    const secretPath = join(runDir, "captures", "02-secret.png");
    writeFileSync(cleanPath, cleanBytes);
    writeFileSync(secretPath, secretBytes);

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
          id: "run-triage-1",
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
            text_hash: sha256("Checkout renders"),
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
            title_hash: sha256("Discount rounding edge case"),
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
      sha256,
      true,
    );
    const bundlePath = join(runDir, "bundle.json");
    writeFileSync(bundlePath, JSON.stringify(bundle, null, 2));

    const replay: ReplayManifest = {
      schema: REPLAY_MANIFEST_SCHEMA,
      run_id: "run-triage-1",
      redaction_enforced: true,
      frames: [
        { seq: 1, at: "2026-12-18T09:58:01Z", action: "click", url: "https://staging.example.com/cart", target: "#apply", detail: null, build_sha: HEAD_SHA, build_state: "known", capture_sha256: null, withheld_reason: null },
        { seq: 2, at: "2026-12-18T09:58:02Z", action: "screenshot", url: "https://staging.example.com/cart", target: null, detail: "clean-view", build_sha: HEAD_SHA, build_state: "known", capture_sha256: cleanHash, withheld_reason: null },
        { seq: 3, at: "2026-12-18T09:58:03Z", action: "screenshot", url: "https://staging.example.com/cart", target: null, detail: "secret-view", build_sha: HEAD_SHA, build_state: "known", capture_sha256: secretHash, withheld_reason: "page displays a session or credential secret" },
      ],
    };

    const handle = await startTriageServer({
      runDir,
      bundlePath,
      bundle,
      replay,
      captures: [
        { sha256: cleanHash, filePath: cleanPath, mediaType: "image/png" },
        // Even if caller accidentally passes withheld capture, server must refuse it!
        { sha256: secretHash, filePath: secretPath, mediaType: "image/png" },
      ],
      actorId: "act-reviewer01",
      now: () => "2026-12-18T10:05:00Z",
    });

    try {
      // 1. Unauthorized GET refused
      const unauthGet = await fetch(`${handle.origin}/`);
      assert.equal(unauthGet.status, 401);

      // 2. Authorized GET returns escaped HTML with strict CSP + withheld placeholder + publish handoff cmd
      const pageRes = await fetch(handle.url);
      assert.equal(pageRes.status, 200);
      assert.match(pageRes.headers.get("content-security-policy") ?? "", /default-src 'none'/);
      assert.equal(pageRes.headers.get("x-frame-options"), "DENY");
      assert.equal(pageRes.headers.get("x-content-type-options"), "nosniff");
      const html = await pageRes.text();
      assert.match(html, /Screenshot withheld/);
      assert.match(html, /fst publish acme\/shop#9 --run-by person --confirm --run run-triage-1/);
      assert.equal(html.includes(secretHash), false, "withheld capture hash must not be linked in HTML");

      // 3. Clean capture is served; withheld capture returns 404 even by direct hash
      const cleanCapRes = await fetch(`${handle.origin}/captures/${cleanHash}?token=${handle.token}`);
      assert.equal(cleanCapRes.status, 200);
      assert.equal(await cleanCapRes.text(), cleanBytes);

      const withheldCapRes = await fetch(`${handle.origin}/captures/${secretHash}?token=${handle.token}`);
      assert.equal(withheldCapRes.status, 404);

      // 4. POST without token -> 401; POST with cross-origin Origin -> 403
      const unauthPost = await fetch(`${handle.origin}/api/decision`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ decisions: [] }),
      });
      assert.equal(unauthPost.status, 401);

      const csrfPost = await fetch(`${handle.origin}/api/decision`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-fieldstation-token": handle.token,
          origin: "https://evil.example",
        },
        body: JSON.stringify({ decisions: [] }),
      });
      assert.equal(csrfPost.status, 403);

      // 5. Rejects @-mention, internal email, secret assignments, and invalid state combos in decisions
      const badDecisionPayloads = [
        [{ findingId: "fnd-1", validity: "dismissed", severity: null, plan: null, dismissalReason: "Duplicate of @alice issue" }],
        [{ findingId: "fnd-1", validity: "dismissed", severity: null, plan: null, dismissalReason: "Contact alice@internal" }],
        [{ findingId: "fnd-1", validity: "dismissed", severity: null, plan: null, dismissalReason: "Used password=SuperSecret123" }],
        [{ findingId: "fnd-1", validity: "dismissed", severity: null, plan: "fix", dismissalReason: null }],
        [{ findingId: "fnd-1", validity: null, severity: "high", plan: null, dismissalReason: null }],
      ];
      for (const decisions of badDecisionPayloads) {
        const badPost = await fetch(`${handle.origin}/api/decision`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-fieldstation-token": handle.token,
          },
          body: JSON.stringify({ decisions }),
        });
        assert.equal(badPost.status, 400, `expected 400 for ${JSON.stringify(decisions)}`);
      }

      // Cross-site Sec-Fetch-Site is rejected with 403
      const crossSitePost = await fetch(`${handle.origin}/api/decision`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-fieldstation-token": handle.token,
          "sec-fetch-site": "cross-site",
        },
        body: JSON.stringify({ decisions: [] }),
      });
      assert.equal(crossSitePost.status, 403);

      // 6. Valid decision updates & re-seals bundle.json cleanly
      const savePost = await fetch(`${handle.origin}/api/decision`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-fieldstation-token": handle.token,
        },
        body: JSON.stringify({
          decisions: [
            { findingId: "fnd-1", validity: "confirmed", severity: "high", plan: "fix", dismissalReason: null },
          ],
        }),
      });
      assert.equal(savePost.status, 200);
      const saveJson = (await savePost.json()) as { ok: boolean; updatedCount: number; bundleSha256: string };
      assert.equal(saveJson.ok, true);
      assert.equal(saveJson.updatedCount, 1);

      // 7. Finish closes server cleanly
      const finishPost = await fetch(`${handle.origin}/api/finish`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-fieldstation-token": handle.token,
        },
        body: "{}",
      });
      assert.equal(finishPost.status, 200);

      const result = await handle.done;
      assert.equal(result.finishedBy, "user");
      assert.equal(result.decisionsUpdated, 1);

      const diskBundle = JSON.parse(readFileSync(bundlePath, "utf8")) as VerificationEvidenceBundle;
      assert.deepEqual(validateEvidenceBundle(diskBundle, sha256), []);
      assert.equal(diskBundle.integrity.bundle_sha256, saveJson.bundleSha256);
      assert.equal(diskBundle.findings[0]!.human_decision?.validity, "confirmed");
      assert.equal(diskBundle.findings[0]!.human_decision?.plan, "fix");
      assert.equal(diskBundle.findings[0]!.human_decision?.decided_by_actor, "act-reviewer01");
      const grade = gradeEvidenceBundle(diskBundle, HEAD_SHA);
      assert.equal(grade.claim, "reported-failure");
      assert.equal(grade.sufficiency, "unknown");
    } finally {
      await handle.close();
    }
  });

  test("renders verified plain-English notes, limits, and linked thumbnails, and falls back on tampered hash", async () => {
    const runDir = join(dir, "run-triage-notes");
    mkdirSync(join(runDir, "captures"), { recursive: true });
    const cleanBytes = "clean-thumb-png";
    const cleanHash = sha256(cleanBytes);
    const cleanPath = join(runDir, "captures", "01-thumb.png");
    writeFileSync(cleanPath, cleanBytes);

    const bundle = sealEvidenceBundle(
      {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: "2026-12-18T10:00:00Z",
        change: {
          host: "github.com",
          repo: "acme/shop",
          pr: 14,
          head_sha: HEAD_SHA,
          checked_sha: HEAD_SHA,
          build_state: "known",
          pr_head_served: true,
        },
        run: {
          id: "run-triage-notes",
          kind: "review",
          follows: null,
          started_at: "2026-12-18T09:58:00Z",
          ended_at: "2026-12-18T10:00:00Z",
          end: "completed",
          change_verified: false,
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
        checks: [],
        limits: [{ id: "lim-mfa", summary_hash: sha256("Admin refund flow blocked by MFA") }],
        findings: [
          {
            id: "fnd-1",
            title_hash: sha256("Discount total drops below zero"),
            check_id: null,
            basis: "seen",
            withdrawn_by_agent: false,
            evidence_hashes: [cleanHash],
            retests: [],
            human_decision: null,
          },
        ],
        human_post: null,
      },
      sha256,
      true,
    );
    const bundlePath = join(runDir, "bundle.json");
    writeFileSync(bundlePath, JSON.stringify(bundle, null, 2));

    const validNotes = buildRunNotes({
      runId: "run-triage-notes",
      checks: [],
      limits: [{ id: "lim-mfa", summary: "Admin refund flow blocked by MFA" }],
      findings: [
        {
          id: "fnd-1",
          title: "Discount total drops below zero",
          summary: "Applying SAVE50 twice rendered -$10.00 in the checkout summary.",
          check_id: null,
          evidence_hashes: [cleanHash],
        },
      ],
    });

    const handle = await startTriageServer({
      runDir,
      bundlePath,
      bundleDisplayPath: ".fieldstation/runs/run-triage-notes/bundle.json",
      ingestedBundleSha256: bundle.integrity.bundle_sha256,
      bundle,
      replay: null,
      notes: validNotes,
      captures: [{ sha256: cleanHash, filePath: cleanPath, mediaType: "image/png" }],
      actorId: "act-reviewer01",
    });
    try {
      const html = await (await fetch(handle.url)).text();
      // Inline <script> must be syntactically valid JS and include the Safari closedBy fallback
      const scriptMatch = /<script nonce="[0-9a-f]+">([\s\S]*?)<\/script>/.exec(html);
      assert.ok(scriptMatch !== null, "expected nonce-protected inline script");
      assert.doesNotThrow(() => new Function(scriptMatch[1]!));
      assert.match(scriptMatch[1]!, /"closedBy" in HTMLDialogElement\.prototype/);
      // Plain-English notes, limits, linked lightbox thumbnails, and modern dialog/dark-mode markup
      assert.match(html, /Discount total drops below zero/);
      assert.match(html, /Applying SAVE50 twice rendered -\$10\.00/);
      assert.match(html, /Admin refund flow blocked by MFA/);
      assert.match(html, /class="finding-thumbs"/);
      assert.match(html, new RegExp(`/captures/${cleanHash}`));
      assert.match(html, /<meta name="color-scheme" content="light dark">/);
      assert.match(html, /<dialog id="lightbox" class="lightbox" closedby="any"/);
      assert.match(html, /overscroll-behavior:\s*contain/);
      assert.match(html, /id="copy-cmd-btn"/);
      // Conditional dismissal note is hidden by default when finding is undecided
      assert.match(html, /<div class="dismissal-wrap" hidden>/);

      // Default visible screen (outside <details> and <script>) has zero raw ledger jargon
      const visibleHtml = html
        .replace(/<details[\s\S]*?<\/details>/g, "")
        .replace(/<script[\s\S]*?<\/script>/g, "")
        .replace(/<style[\s\S]*?<\/style>/g, "");
      assert.equal(visibleHtml.includes("Claim:"), false);
      assert.equal(visibleHtml.includes("Provenance:"), false);
      assert.equal(visibleHtml.includes("Sufficiency:"), false);
      assert.equal(visibleHtml.includes("title_hash"), false);
      assert.equal(visibleHtml.includes(">Validity<"), false);
      // Audit metadata remains inside <details>
      assert.match(html, /<details class="audit-details">[\s\S]*Claim:[\s\S]*Provenance:[\s\S]*Sufficiency:[\s\S]*<\/details>/);

      // Already ingested bundle renders plain `fst publish` without chained `fst collect`
      assert.match(
        html,
        /<pre id="handoff-cmd" class="cmd">fst publish acme\/shop#14 --run-by person --confirm --run run-triage-notes<\/pre>/,
      );

      // Saving a new decision re-seals the bundle so `/api/decision` switches handoffCmd to chained `fst collect && fst publish`
      const saveRes = await fetch(`${handle.origin}/api/decision`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({
          decisions: [
            { findingId: "fnd-1", validity: "dismissed", severity: null, plan: null, dismissalReason: "Expected rounding" },
          ],
        }),
      });
      assert.equal(saveRes.status, 200);
      const savePayload = (await saveRes.json()) as {
        ok: boolean;
        ingested: boolean;
        handoffCmd: string;
        verdict: { badge: string };
      };
      assert.equal(savePayload.ok, true);
      assert.equal(savePayload.ingested, false);
      assert.equal(
        savePayload.handoffCmd,
        "fst collect acme/shop#14 --bundle .fieldstation/runs/run-triage-notes/bundle.json && fst publish acme/shop#14 --run-by person --confirm --run run-triage-notes",
      );

      // After saving dismissed, reloading page shows the dismissal note input unhidden
      const reloadedHtml = await (await fetch(handle.url)).text();
      assert.match(reloadedHtml, /<div class="dismissal-wrap">/);
      assert.match(reloadedHtml, /value="Expected rounding"/);

      // Validation error includes findingId for inline per-finding error rendering
      const badRes = await fetch(`${handle.origin}/api/decision`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({
          decisions: [
            { findingId: "fnd-1", validity: "dismissed", severity: null, plan: "fix", dismissalReason: null },
          ],
        }),
      });
      assert.equal(badRes.status, 400);
      const badPayload = (await badRes.json()) as { error: string; findingId?: string };
      assert.equal(badPayload.findingId, "fnd-1");
    } finally {
      await handle.close();
    }

    // Tampered notes must never render untrusted title text
    const tamperedNotes = {
      ...validNotes,
      findings: [{ ...validNotes.findings[0]!, title: "Spoofed benign title" }],
    };
    const tamperedHandle = await startTriageServer({
      runDir,
      bundlePath,
      bundle,
      replay: null,
      notes: tamperedNotes,
      captures: [{ sha256: cleanHash, filePath: cleanPath, mediaType: "image/png" }],
      actorId: "act-reviewer01",
    });
    try {
      const html = await (await fetch(tamperedHandle.url)).text();
      assert.equal(html.includes("Spoofed benign title"), false);
      assert.match(html, /note hash mismatch/);
    } finally {
      await tamperedHandle.close();
    }
  });

  test("gates POST /api/publish behind CSRF/token, explicit human confirmation, bundle SHA match, and redacts errors", async () => {
    const runDir = join(dir, "run-triage-publish-unit");
    mkdirSync(join(runDir, "captures"), { recursive: true });
    const cleanBytes = "unit-clean-png";
    const cleanHash = sha256(cleanBytes);
    const cleanPath = join(runDir, "captures", "01-clean.png");
    writeFileSync(cleanPath, cleanBytes);

    const bundle = sealEvidenceBundle(
      {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: "2026-12-18T10:00:00Z",
        change: {
          host: "github.com",
          repo: "acme/shop",
          pr: 20,
          head_sha: HEAD_SHA,
          checked_sha: HEAD_SHA,
          build_state: "known",
          pr_head_served: true,
        },
        run: {
          id: "run-triage-publish-unit",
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
            passwords_hidden_count: 0,
            own_agent: false,
          },
          initiated_by: { actor_id: "act-123456789abc", github_login_hash: null, is_pr_author: null },
        },
        risk_and_scope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
        checks: [
          {
            id: "chk-1",
            text_hash: sha256("Flow works"),
            source: "ticket",
            outcome: "passed",
            basis: "seen",
            evidence_hashes: [cleanHash],
          },
        ],
        limits: [],
        findings: [],
        human_post: null,
      },
      sha256,
      true,
    );
    const bundlePath = join(runDir, "bundle.json");
    writeFileSync(bundlePath, JSON.stringify(bundle, null, 2));

    let eligible = true;
    let shouldFailWithSecret = false;
    let publishCalls = 0;
    const handle = await startTriageServer({
      runDir,
      bundlePath,
      bundle,
      replay: null,
      captures: [{ sha256: cleanHash, filePath: cleanPath, mediaType: "image/png" }],
      actorId: "act-reviewer01",
      publishHandler: {
        preview: (b) => ({
          eligible,
          blockedReason: eligible ? null : "Run is stale.",
          pr: `${b.change.repo}#${b.change.pr}`,
          targetSha: b.change.head_sha,
          statusState: "pending",
          statusSummary: "Needs attention · no standing approval",
          attachmentCount: 1,
          withheldCount: 1,
          willIngest: publishCalls === 0,
          ingested: publishCalls > 0,
        }),
        publish: async (req) => {
          publishCalls++;
          assert.equal(req.confirmed, true);
          assert.equal(req.runBy, "person");
          assert.equal(req.expectedBundleSha256, bundle.integrity.bundle_sha256);
          if (shouldFailWithSecret) {
            throw new Error("GitHub rejected token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456 on request");
          }
          return {
            ok: true,
            ingested: true,
            commitSha: HEAD_SHA,
            commitStatus: {
              status: "published",
              context: "Fieldstation",
              state: "pending",
              description: "Needs attention on aaaaaaa",
              targetUrl: "https://github.com/acme/shop/pull/20#issuecomment-501",
            },
            comment: {
              status: "created",
              id: "501",
              url: "https://github.com/acme/shop/pull/20#issuecomment-501",
            },
            artifact: {
              status: "skipped",
              reason: "gh-pr-artifact extension not installed",
              url: null,
            },
            notices: ["gh-pr-artifact extension not installed"],
          };
        },
      },
    });

    try {
      // HTML renders accessible confirmation <dialog> with 3-part approval summary, without role="dialog"/aria-modal, autofocus on Cancel, and valid JS
      const html = await (await fetch(handle.url)).text();
      assert.match(html, /id="publish-open-btn"/);
      assert.match(html, /<dialog id="publish-dialog" class="confirm-dialog" aria-labelledby="publish-dialog-title">/);
      assert.match(html, /<h1 id="publish-dialog-title">Post verification to GitHub\?<\/h1>/);
      assert.match(html, /<dt>1\. Produced by<\/dt>/);
      assert.match(
        html,
        /<code id="pub-dlg-source">claude-code \(model: claude-sonnet-4-6, confinement: agent-settings\) · run run-triage-publish-unit<\/code>/,
      );
      assert.match(html, /<dt>2\. Pull request<\/dt>/);
      assert.match(html, new RegExp(`<code id="pub-dlg-sha">${HEAD_SHA}<\\/code>`));
      assert.match(html, /id="pub-dlg-surfaces"/);
      assert.match(html, /<dt>3\. Data leaving<\/dt>/);
      assert.match(
        html,
        /<dd id="pub-dlg-attachments">1 verified screenshot · 1 withheld excluded · notes\.json excluded · zero secrets \/ zero PII<\/dd>/,
      );
      assert.match(html, /<button id="pub-dlg-cancel" type="button" autofocus>Cancel<\/button>/);
      assert.equal(html.includes('role="dialog"'), false);
      assert.equal(html.includes("aria-modal"), false);
      const scriptMatch = /<script nonce="[0-9a-f]+">([\s\S]*?)<\/script>/.exec(html);
      assert.ok(scriptMatch !== null);
      assert.doesNotThrow(() => new Function(scriptMatch[1]!));
      const visibleHtml = html
        .replace(/<details[\s\S]*?<\/details>/g, "")
        .replace(/<script[\s\S]*?<\/script>/g, "")
        .replace(/<style[\s\S]*?<\/style>/g, "");
      assert.equal(visibleHtml.includes("Claim:"), false);
      assert.equal(visibleHtml.includes("Provenance:"), false);
      assert.equal(visibleHtml.includes("Sufficiency:"), false);

      // 1. CSRF & token gating on /api/publish
      const unauth = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(unauth.status, 401);

      const badOrigin = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-fieldstation-token": handle.token,
          origin: "https://evil.example",
        },
        body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(badOrigin.status, 403);

      const crossSite = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-fieldstation-token": handle.token,
          "sec-fetch-site": "cross-site",
        },
        body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(crossSite.status, 403);

      // 2. Confirmation, runBy, and bundleSha256 enforcement
      const noConfirm = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({ confirmed: false, runBy: "person", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(noConfirm.status, 400);

      const agentRunBy = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({ confirmed: true, runBy: "agent", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(agentRunBy.status, 400);

      const wrongSha = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: "0".repeat(64) }),
      });
      assert.equal(wrongSha.status, 409);
      assert.equal(publishCalls, 0);

      // 3. Refuses when preview reports ineligible
      eligible = false;
      const blocked = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(blocked.status, 400);
      assert.equal(publishCalls, 0);
      eligible = true;

      // 4. Redacts any secret leaked in handler error messages
      shouldFailWithSecret = true;
      const errRes = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(errRes.status, 400);
      const errJson = (await errRes.json()) as { error: string };
      assert.equal(errJson.error.includes("ghp_"), false, "secret token must be redacted from error response");
      assert.match(errJson.error, /\[REDACTED\]/);
      shouldFailWithSecret = false;

      // 5. Confirmed human publish succeeds and records result in handle.done
      const okRes = await fetch(`${handle.origin}/api/publish`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: JSON.stringify({ confirmed: true, runBy: "person", bundleSha256: bundle.integrity.bundle_sha256 }),
      });
      assert.equal(okRes.status, 200);
      const okJson = (await okRes.json()) as {
        ok: boolean;
        ingested: boolean;
        handoffCmd: string;
        published: { comment: { url: string }; artifact: { status: string } };
      };
      assert.equal(okJson.ok, true);
      assert.equal(okJson.ingested, true);
      assert.equal(okJson.published.comment.url, "https://github.com/acme/shop/pull/20#issuecomment-501");
      assert.equal(okJson.published.artifact.status, "skipped");
      assert.equal(
        okJson.handoffCmd,
        "fst publish acme/shop#20 --run-by person --confirm --run run-triage-publish-unit",
      );

      await fetch(`${handle.origin}/api/finish`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-fieldstation-token": handle.token },
        body: "{}",
      });
      const result = await handle.done;
      assert.equal(result.published?.commitSha, HEAD_SHA);
      assert.equal(result.published?.comment.url, "https://github.com/acme/shop/pull/20#issuecomment-501");
    } finally {
      await handle.close();
    }
  });
});
