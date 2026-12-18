import { canonicalize } from "@fieldstation/core";

export const EVIDENCE_BUNDLE_SCHEMA = "fieldstation-evidence/1" as const;

export type EvidenceBasis = "seen" | "inferred" | "own-tools";
export type ConfinementKind = "container" | "agent-settings" | "none";
export type RiskTier = "low" | "standard" | "high";
export type ReviewDepth = "quick" | "standard" | "deep" | "break-glass";

export interface VerificationEvidenceBundleBody {
  readonly schema: typeof EVIDENCE_BUNDLE_SCHEMA;
  readonly exported_at: string;

  readonly change: {
    readonly host: string;
    readonly repo: string;
    readonly pr: number;
    readonly head_sha: string | null;
    readonly checked_sha: string | null;
    readonly build_state: "known" | "changed" | "unverified";
    readonly pr_head_served: boolean | null;
  };

  readonly run: {
    readonly id: string;
    readonly kind: "review" | "retest" | "follow-up" | "comparison";
    readonly follows: string | null;
    readonly started_at: string;
    readonly ended_at: string | null;
    readonly end: string | null;
    readonly change_verified: boolean | null;
  };

  readonly execution: {
    readonly executor_kind: "claude-code" | "own-agent" | "deterministic-retest" | "test";
    readonly model: string | null;
    readonly confinement: ConfinementKind;
    readonly guarantees: {
      readonly confined: boolean;
      readonly fenced: boolean;
      readonly captures_by_fieldstation: number;
      readonly passwords_hidden_count: number;
      readonly own_agent: boolean;
    };
    readonly initiated_by: {
      readonly actor_id: string;
      readonly github_login_hash: string | null;
      readonly is_pr_author: boolean | null;
    };
  };

  readonly risk_and_scope: {
    readonly depth: ReviewDepth | null;
    readonly tier: RiskTier | null;
    readonly matched_areas: readonly { readonly name: string; readonly risk: RiskTier }[];
    readonly skipped_reason: string | null;
  };

  readonly checks: readonly {
    readonly id: string;
    readonly text_hash: string;
    readonly source: "ticket" | "cover-note" | "proposed";
    readonly outcome: "passed" | "failed" | "blocked" | "unknown" | null;
    readonly basis: EvidenceBasis | null;
    readonly evidence_hashes: readonly string[];
  }[];

  readonly limits: readonly {
    readonly id: string;
    readonly summary_hash: string;
  }[];

  readonly findings: readonly {
    readonly id: string;
    readonly title_hash: string;
    readonly check_id: string | null;
    readonly basis: EvidenceBasis;
    readonly withdrawn_by_agent: boolean;
    readonly evidence_hashes: readonly string[];
    readonly retests: readonly {
      readonly run_id: string;
      readonly kind: "fresh_start" | "verify";
      readonly outcome: string;
      readonly checked_sha: string | null;
    }[];
    readonly human_decision: {
      readonly validity: "confirmed" | "disputed" | "dismissed" | null;
      readonly dismissal_reason: string | null;
      readonly severity: string | null;
      readonly plan: "fix" | "later" | "accept-risk" | "wont-fix" | null;
      readonly decided_by_actor: string | null;
      readonly decided_at: string | null;
    } | null;
  }[];

  readonly human_post: {
    readonly pr_status_set: boolean;
    readonly pr_status_state: "success" | "failure" | null;
    readonly posted_sha: string | null;
    readonly posted_by_actor: string | null;
    readonly posted_at: string | null;
    readonly pr_artifact_url: string | null;
  } | null;
}

export interface VerificationEvidenceBundle extends VerificationEvidenceBundleBody {
  readonly integrity: {
    readonly bundle_sha256: string;
    readonly redaction_enforced: boolean;
  };
}

const FULL_SHA = /^[0-9a-f]{40}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const MENTION = /@[A-Za-z0-9]/;

export function bundleDigest(
  body: VerificationEvidenceBundleBody,
  sha256Hex: (text: string) => string,
): string {
  return sha256Hex(canonicalize(body));
}

export function sealEvidenceBundle(
  body: VerificationEvidenceBundleBody,
  sha256Hex: (text: string) => string,
  redactionEnforced: boolean,
): VerificationEvidenceBundle {
  return {
    ...body,
    integrity: {
      bundle_sha256: bundleDigest(body, sha256Hex),
      redaction_enforced: redactionEnforced,
    },
  };
}

/** Validates structural, SHA, integrity, and no-@-mention invariants on a verification bundle. */
export function validateEvidenceBundle(
  bundle: VerificationEvidenceBundle,
  sha256Hex: (text: string) => string,
): readonly string[] {
  const errors: string[] = [];
  if (bundle.schema !== EVIDENCE_BUNDLE_SCHEMA) {
    errors.push(`unsupported schema: ${String(bundle.schema)}`);
  }
  if (bundle.change.head_sha !== null && !FULL_SHA.test(bundle.change.head_sha)) {
    errors.push("change.head_sha must be a full 40-character lowercase SHA or null");
  }
  if (bundle.change.checked_sha !== null && !FULL_SHA.test(bundle.change.checked_sha)) {
    errors.push("change.checked_sha must be a full 40-character lowercase SHA or null");
  }
  if (!SHA256_HEX.test(bundle.integrity.bundle_sha256)) {
    errors.push("integrity.bundle_sha256 must be a 64-character hex SHA-256");
  } else {
    const { integrity: _integrity, ...body } = bundle;
    const expected = bundleDigest(body, sha256Hex);
    if (expected !== bundle.integrity.bundle_sha256) {
      errors.push("integrity.bundle_sha256 does not match canonical bundle content");
    }
  }
  if (MENTION.test(bundle.execution.initiated_by.actor_id)) {
    errors.push("execution.initiated_by.actor_id must not contain @-mentions");
  }
  if (bundle.run.change_verified === true) {
    const hasUnreached = bundle.checks.some(
      (c) =>
        (c.outcome !== "passed" && c.outcome !== "failed") ||
        c.basis === "inferred" ||
        c.basis === "own-tools",
    );
    if (bundle.checks.length === 0 || hasUnreached) {
      errors.push("run.change_verified cannot be true when checks are empty, unreached, inferred, or own-tools");
    }
  }
  return errors;
}
