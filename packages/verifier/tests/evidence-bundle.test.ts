import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  EVIDENCE_BUNDLE_SCHEMA,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from "../src/index.ts";

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

function sampleBody(): VerificationEvidenceBundleBody {
  const sha = "a".repeat(40);
  return {
    schema: EVIDENCE_BUNDLE_SCHEMA,
    exported_at: "2026-12-17T20:00:00Z",
    change: {
      host: "github.com",
      repo: "acme/shop",
      pr: 42,
      head_sha: sha,
      checked_sha: sha,
      build_state: "known",
      pr_head_served: true,
    },
    run: {
      id: "run-001",
      kind: "review",
      follows: null,
      started_at: "2026-12-17T19:55:00Z",
      ended_at: "2026-12-17T19:59:00Z",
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
      initiated_by: {
        actor_id: "act-123456789abc",
        github_login_hash: sha256("alice"),
        is_pr_author: false,
      },
    },
    risk_and_scope: {
      depth: "standard",
      tier: "high",
      matched_areas: [{ name: "checkout", risk: "high" }],
      skipped_reason: null,
    },
    checks: [
      {
        id: "chk-1",
        text_hash: sha256("Checkout discount clamps at zero"),
        source: "ticket",
        outcome: "passed",
        basis: "seen",
        evidence_hashes: [sha256("png-bytes")],
      },
    ],
    limits: [],
    findings: [],
    human_post: null,
  };
}

test("sealEvidenceBundle produces a valid bundle", () => {
  const sealed = sealEvidenceBundle(sampleBody(), sha256, true);
  assert.deepEqual(validateEvidenceBundle(sealed, sha256), []);
});

test("validateEvidenceBundle catches tampered content", () => {
  const sealed = sealEvidenceBundle(sampleBody(), sha256, true);
  const tampered = { ...sealed, run: { ...sealed.run, id: "run-999" } };
  const errors = validateEvidenceBundle(tampered, sha256);
  assert.ok(errors.some((e) => e.includes("bundle_sha256")));
});

test("validateEvidenceBundle rejects change_verified=true on inferred checks", () => {
  const body = sampleBody();
  const bad = sealEvidenceBundle(
    {
      ...body,
      checks: [{ ...body.checks[0]!, basis: "inferred" }],
    },
    sha256,
    true,
  );
  const errors = validateEvidenceBundle(bad, sha256);
  assert.ok(errors.some((e) => e.includes("change_verified")));
});

test("validateEvidenceBundle rejects @-mentions in actor_id", () => {
  const body = sampleBody();
  const bad = sealEvidenceBundle(
    {
      ...body,
      execution: {
        ...body.execution,
        initiated_by: { ...body.execution.initiated_by, actor_id: "@alice" },
      },
    },
    sha256,
    true,
  );
  const errors = validateEvidenceBundle(bad, sha256);
  assert.ok(errors.some((e) => e.includes("@-mentions")));
});
