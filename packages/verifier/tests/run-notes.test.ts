import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { EVIDENCE_BUNDLE_SCHEMA, sealEvidenceBundle } from "@fieldstationsh/core";

import {
  FieldstationMcpServer,
  REDACTED,
  RUN_NOTES_SCHEMA,
  Redactor,
  buildRunNotes,
  readOptionalRunNotes,
  resolveRunNotes,
  sanitizeNoteText,
  validateRunNotes,
  writeRunNotesAtomic,
  type BrowserDriver,
} from "../src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-run-notes-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const HEAD_SHA = "b".repeat(40);

describe("local-only redacted run notes (run-notes.ts)", () => {
  test("sanitizeNoteText scrubs session secrets, baseline tokens, URL params, emails, and @-mentions", () => {
    const redactor = new Redactor(["SuperSecretSessionValue123"]);
    const raw = [
      "Checkout broke for @alice (alice@example.com) at https://staging.example.com/pay?token=abc123&ok=1",
      "with session SuperSecretSessionValue123 and ghp_123456789012345678901234567890123456",
      "and password=MyPassword999",
    ].join(" ");
    const clean = sanitizeNoteText(raw, { redactText: (t) => redactor.redact(t) });
    assert.equal(clean.includes("@alice"), false);
    assert.equal(clean.includes("alice@example.com"), false);
    assert.equal(clean.includes("abc123"), false);
    assert.equal(clean.includes("SuperSecretSessionValue123"), false);
    assert.equal(clean.includes("ghp_123456789012345678901234567890123456"), false);
    assert.equal(clean.includes("MyPassword999"), false);
    assert.equal(clean.includes("ok=1"), true);
    assert.equal(clean.includes(REDACTED), true);
  });

  test("FieldstationMcpServer.buildNotes() hashes match sealed bundle.json even when secrets/PII are sanitized", async () => {
    const redactor = new Redactor(["SessionCookieVal987654"]);
    const shotHash = sha256("fake-png-bytes");
    const buildSummary = {
      checked_sha: HEAD_SHA,
      build_state: "known" as const,
      pr_head_served: true,
      observed_values: [HEAD_SHA],
      last_reason: null,
    };
    const buildReading = {
      value: HEAD_SHA,
      reason: null,
    };
    const driver: BrowserDriver = {
      runId: "run-notes-1",
      allowedOrigins: ["https://staging.example.com"],
      hiddenCredentialCount: 1,
      start: async () => {},
      navigate: async () => ({ url: "https://staging.example.com", status: 200, build: buildReading }),
      snapshot: async () => ({ title: "Checkout", url: "https://staging.example.com", text: "ok", interactive: [], build: buildSummary }),
      click: async () => ({ ok: true, url: "https://staging.example.com" }),
      type: async () => ({ ok: true, url: "https://staging.example.com" }),
      press: async () => ({ ok: true, url: "https://staging.example.com" }),
      screenshot: async () => ({
        sha256: shotHash,
        url: "https://staging.example.com",
        withheld: false,
        withheldReason: null,
        imageBase64: null,
      }),
      checkBuild: async () => buildReading,
      consoleLogs: () => [],
      networkSummary: () => [],
      buildSummary: () => buildSummary,
      captures: () => [
        {
          sha256: shotHash,
          mediaType: "image/png",
          bytes: new Uint8Array([1, 2, 3]),
          filename: "01-cap.png",
          filePath: "/tmp/cap.png",
          url: "https://staging.example.com",
          label: "cap",
          withheldReason: null,
        },
      ],
      replayManifest: () => ({ schema: "fieldstation-replay/1", run_id: "run-notes-1", redaction_enforced: true, frames: [] }),
      redactText: (t) => redactor.redact(t),
      close: async () => {},
    };

    const mcp = new FieldstationMcpServer(driver);
    await mcp.handleRequest({
      id: 1,
      method: "tools/call",
      params: {
        name: "report_check",
        arguments: {
          id: "chk-1",
          text: "Checkout total clamps at zero",
          source: "ticket",
          outcome: "failed",
          basis: "seen",
          evidence_hashes: [shotHash],
          reason: "Saw -$5.00 after applying promo for alice@example.com",
        },
      },
    });
    await mcp.handleRequest({
      id: 2,
      method: "tools/call",
      params: {
        name: "report_limit",
        arguments: {
          id: "lim-1",
          summary: "Admin portal blocked by SSO for SessionCookieVal987654",
        },
      },
    });
    await mcp.handleRequest({
      id: 3,
      method: "tools/call",
      params: {
        name: "report_finding",
        arguments: {
          id: "fnd-1",
          title: "Negative total shown for @bob",
          check_id: "chk-1",
          basis: "seen",
          evidence_hashes: [shotHash],
          summary: "Applying SAVE50 twice dropped total below $0 at https://staging.example.com/cart?api_key=secret999",
        },
      },
    });

    const bundle = mcp.sealBundle({
      change: { host: "github.com", repo: "acme/shop", pr: 12, head_sha: HEAD_SHA },
      startedAt: "2026-12-18T10:00:00Z",
      endedAt: "2026-12-18T10:01:00Z",
      end: "completed",
      executorKind: "claude-code",
      model: "claude-sonnet-4-6",
      confinement: "agent-settings",
      ownAgent: false,
      initiatedBy: { actor_id: "act-123", github_login_hash: null, is_pr_author: null },
      riskAndScope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
    });
    const notes = mcp.buildNotes();
    assert.equal(notes.schema, RUN_NOTES_SCHEMA);
    assert.equal(notes.run_id, "run-notes-1");
    assert.equal(JSON.stringify(notes).includes("SessionCookieVal987654"), false);
    assert.equal(JSON.stringify(notes).includes("alice@example.com"), false);
    assert.equal(JSON.stringify(notes).includes("@bob"), false);
    assert.equal(JSON.stringify(notes).includes("secret999"), false);

    const resolved = resolveRunNotes(bundle, notes);
    assert.equal(resolved.runMismatch, false);
    const fnd = resolved.findings.get("fnd-1");
    assert.equal(fnd?.status, "verified");
    if (fnd?.status === "verified") {
      assert.equal(fnd.note.title, "Negative total shown for [REDACTED]");
      assert.deepEqual(fnd.note.evidence_hashes, [shotHash]);
    }
    const chk = resolved.checks.get("chk-1");
    assert.equal(chk?.status, "verified");
    const lim = resolved.limits.get("lim-1");
    assert.equal(lim?.status, "verified");
  });

  test("writeRunNotesAtomic enforces 0o600 & zero-PII, readOptionalRunNotes rejects symlink escapes, and resolveRunNotes flags tampered hashes", () => {
    const runDir = join(dir, "run-atomic");
    mkdirSync(runDir, { recursive: true });

    const shotHash = sha256("cap");
    const bundle = sealEvidenceBundle(
      {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: "2026-12-18T10:00:00Z",
        change: {
          host: "github.com",
          repo: "acme/shop",
          pr: 1,
          head_sha: HEAD_SHA,
          checked_sha: HEAD_SHA,
          build_state: "known",
          pr_head_served: true,
        },
        run: {
          id: "run-atomic",
          kind: "review",
          follows: null,
          started_at: "2026-12-18T09:59:00Z",
          ended_at: "2026-12-18T10:00:00Z",
          end: "completed",
          change_verified: false,
        },
        execution: {
          executor_kind: "claude-code",
          model: null,
          confinement: "none",
          guarantees: {
            confined: false,
            fenced: false,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 0,
            own_agent: false,
          },
          initiated_by: { actor_id: "act-1", github_login_hash: null, is_pr_author: null },
        },
        risk_and_scope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
        checks: [],
        limits: [{ id: "lim-1", summary_hash: sha256("Blocked by MFA") }],
        findings: [
          {
            id: "fnd-1",
            title_hash: sha256("Button overlaps total"),
            check_id: null,
            basis: "seen",
            withdrawn_by_agent: false,
            evidence_hashes: [shotHash],
            retests: [],
            human_decision: null,
          },
        ],
        human_post: null,
      },
      sha256,
      true,
    );

    const notes = buildRunNotes({
      runId: "run-atomic",
      checks: [],
      limits: [{ id: "lim-1", summary: "Blocked by MFA" }],
      findings: [
        {
          id: "fnd-1",
          title: "Button overlaps total",
          summary: "At 375px width the Pay button overlaps the subtotal row.",
          check_id: null,
          evidence_hashes: [shotHash],
        },
      ],
    });
    const writtenPath = writeRunNotesAtomic(runDir, notes);
    if (process.platform !== "win32") {
      assert.equal(statSync(writtenPath).mode & 0o777, 0o600);
    }
    const loaded = readOptionalRunNotes(runDir);
    assert.equal(loaded.warning, null);
    assert.deepEqual(loaded.notes, notes);

    // Tampered title fails hash check cleanly
    const tampered = validateRunNotes({
      ...notes,
      findings: [{ ...notes.findings[0]!, title: "Tampered title" }],
    });
    const resolvedTampered = resolveRunNotes(bundle, tampered);
    assert.equal(resolvedTampered.findings.get("fnd-1")?.status, "mismatch");
    assert.equal(resolvedTampered.limits.get("lim-1")?.status, "verified");

    // Refuses writing raw PII/secrets if manually constructed bypassing sanitizeNoteText
    assert.throws(
      () =>
        writeRunNotesAtomic(runDir, {
          ...notes,
          findings: [{ ...notes.findings[0]!, summary: "Ping @alice with password=SuperSecret123" }],
        }),
      /Refusing to write notes\.json/,
    );

    // Rejects symlink escape outside runDir
    const outsideFile = join(dir, "outside-notes.json");
    writeFileSync(outsideFile, readFileSync(writtenPath, "utf8"));
    const escapeDir = join(dir, "run-escape");
    mkdirSync(escapeDir, { recursive: true });
    symlinkSync(outsideFile, join(escapeDir, "notes.json"));
    assert.throws(() => readOptionalRunNotes(escapeDir), /escapes run directory/);

    // Malformed JSON degrades gracefully with a warning instead of crashing triage
    const corruptDir = join(dir, "run-corrupt");
    mkdirSync(corruptDir, { recursive: true });
    writeFileSync(join(corruptDir, "notes.json"), "{not-valid-json");
    const corruptRes = readOptionalRunNotes(corruptDir);
    assert.equal(corruptRes.notes, null);
    assert.match(corruptRes.warning ?? "", /could not be loaded/);
  });
});
