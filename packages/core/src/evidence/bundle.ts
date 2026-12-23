// Pure `fieldstation-evidence/1` contract, canonical integrity validation,
// 6-dimension grading (docs/architecture.md Section 3), and conversion to
// `@fieldstationsh/core` ledger `EvidenceItem`s.
//
// Lives in `@fieldstationsh/core` (zero runtime deps, pure ES2024) so both
// `@fieldstationsh/github` and `@fieldstationsh/verifier` share the exact same
// contract without `@fieldstationsh/github` ever importing `@fieldstationsh/verifier`.

import { isCiVerifiedAttestationForCommit, type OperatorAttestation } from '../attestation/signature.ts';
import type { EvidenceItem } from '../input/collected.ts';
import { canonicalize } from '../ledger/jcs.ts';
import { utcSeconds } from '../time/utc.ts';
import {
  CONFINEMENT_KINDS,
  guaranteesLine,
  type ConfinementKind,
  type Guarantees,
} from '../verifier/guarantees.ts';
import { isReviewDepth, isRiskTier, type ReviewDepth, type RiskTier } from '../verifier/risk.ts';
import {
  checkReached,
  checksReached,
  type BundleCheckOutcome,
  type BundleEvidenceBasis,
} from '../verifier/verdict.ts';
import type {
  Claim,
  EvidenceBasis,
  Provenance,
  RevisionApplicability,
  Sufficiency,
} from './dimensions.ts';

export const EVIDENCE_BUNDLE_SCHEMA = 'fieldstation-evidence/1' as const;

export const KNOWN_EXECUTOR_KINDS = [
  'claude-code',
  'codex',
  'gemini-cli',
  'own-agent',
  'deterministic-retest',
  'test',
] as const;
export type KnownExecutorKind = (typeof KNOWN_EXECUTOR_KINDS)[number];
/** Agent-agnostic lowercase executor slug (known built-ins or future adapters). */
export type ExecutorKind = KnownExecutorKind | (string & {});

export const BUILD_STATES = ['known', 'changed', 'unverified'] as const;
export type BuildState = (typeof BUILD_STATES)[number];

export interface VerificationEvidenceBundleBody {
  readonly schema: typeof EVIDENCE_BUNDLE_SCHEMA;
  readonly exported_at: string;

  readonly change: {
    readonly host: string;
    readonly repo: string;
    readonly pr: number;
    readonly head_sha: string | null;
    readonly checked_sha: string | null;
    readonly build_state: BuildState;
    readonly pr_head_served: boolean | null;
  };

  readonly run: {
    readonly id: string;
    readonly kind: 'review' | 'retest' | 'follow-up' | 'comparison';
    readonly follows: string | null;
    readonly started_at: string;
    readonly ended_at: string | null;
    readonly end: string | null;
    readonly change_verified: boolean | null;
  };

  readonly execution: {
    readonly executor_kind: ExecutorKind;
    readonly model: string | null;
    readonly confinement: ConfinementKind;
    readonly guarantees: Guarantees;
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
    readonly source: 'ticket' | 'cover-note' | 'proposed';
    readonly outcome: BundleCheckOutcome | null;
    readonly basis: BundleEvidenceBasis | null;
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
    readonly basis: BundleEvidenceBasis;
    readonly withdrawn_by_agent: boolean;
    readonly evidence_hashes: readonly string[];
    readonly retests: readonly {
      readonly run_id: string;
      readonly kind: 'fresh_start' | 'verify';
      readonly outcome: string;
      readonly checked_sha: string | null;
    }[];
    readonly human_decision: {
      readonly validity: 'confirmed' | 'disputed' | 'dismissed' | null;
      readonly dismissal_reason: string | null;
      readonly severity: string | null;
      readonly plan: 'fix' | 'later' | 'accept-risk' | 'wont-fix' | null;
      readonly decided_by_actor: string | null;
      readonly decided_at: string | null;
    } | null;
  }[];

  readonly human_post: {
    readonly pr_status_set: boolean;
    readonly pr_status_state: 'success' | 'failure' | null;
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

/**
 * The 5 non-authority dimensions derived from a `fieldstation-evidence/1` bundle.
 * `Authority` is computed exclusively by `@fieldstationsh/core` from governed policies
 * and authorized requirements; a verifier bundle never self-authorizes requirements.
 */
export interface BundleGrade {
  readonly claim: Claim;
  readonly basis: EvidenceBasis;
  readonly provenance: Provenance;
  readonly revision: RevisionApplicability;
  readonly sufficiency: Sufficiency;
  readonly reasons: readonly string[];
}

export interface BundleToEvidenceOptions {
  readonly id?: string;
  readonly name?: string;
  readonly locator?: string;
  /** Optional boundary-verified SSH attestation for this bundle. */
  readonly attestation?: OperatorAttestation;
}

const FULL_SHA = /^[0-9a-f]{40}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const MENTION = /@[A-Za-z0-9]/;
const EXECUTOR_SLUG = /^[a-z0-9][a-z0-9._-]{0,31}$/;
const RUN_KINDS = ['review', 'retest', 'follow-up', 'comparison'] as const;
const CHECK_SOURCES = ['ticket', 'cover-note', 'proposed'] as const;
const CHECK_OUTCOMES = ['passed', 'failed', 'blocked', 'unknown'] as const;
const CHECK_BASES = ['seen', 'inferred', 'own-tools'] as const;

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

/** Validates structural, SHA, integrity, honesty, and zero-@-mention invariants on a bundle. */
export function validateEvidenceBundle(
  bundle: VerificationEvidenceBundle,
  sha256Hex: (text: string) => string,
): readonly string[] {
  const errors: string[] = [];
  if (bundle.schema !== EVIDENCE_BUNDLE_SCHEMA) {
    errors.push(`unsupported schema: ${String(bundle.schema)}`);
  }
  if (utcSeconds(bundle.exported_at) === null) {
    errors.push('exported_at must be a UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ)');
  }
  if (typeof bundle.change.host !== 'string' || bundle.change.host.trim() === '') {
    errors.push('change.host must be a non-empty string');
  }
  if (
    typeof bundle.change.repo !== 'string' ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(bundle.change.repo)
  ) {
    errors.push('change.repo must be in owner/repo format');
  }
  if (!Number.isSafeInteger(bundle.change.pr) || bundle.change.pr < 1) {
    errors.push('change.pr must be a positive integer');
  }
  if (bundle.change.head_sha !== null && !FULL_SHA.test(bundle.change.head_sha)) {
    errors.push('change.head_sha must be a full 40-character lowercase SHA or null');
  }
  if (bundle.change.checked_sha !== null && !FULL_SHA.test(bundle.change.checked_sha)) {
    errors.push('change.checked_sha must be a full 40-character lowercase SHA or null');
  }
  if (!(BUILD_STATES as readonly string[]).includes(bundle.change.build_state)) {
    errors.push(`change.build_state must be one of ${BUILD_STATES.join(', ')}`);
  }
  if (bundle.change.pr_head_served !== null && typeof bundle.change.pr_head_served !== 'boolean') {
    errors.push('change.pr_head_served must be boolean or null');
  }
  if (typeof bundle.run.id !== 'string' || bundle.run.id.trim() === '') {
    errors.push('run.id must be a non-empty string');
  }
  if (!(RUN_KINDS as readonly string[]).includes(bundle.run.kind)) {
    errors.push(`run.kind must be one of ${RUN_KINDS.join(', ')}`);
  }
  if (utcSeconds(bundle.run.started_at) === null) {
    errors.push('run.started_at must be a UTC ISO-8601 timestamp');
  }
  if (bundle.run.ended_at !== null && utcSeconds(bundle.run.ended_at) === null) {
    errors.push('run.ended_at must be a UTC ISO-8601 timestamp or null');
  }
  if (!EXECUTOR_SLUG.test(bundle.execution.executor_kind)) {
    errors.push('execution.executor_kind must be a lowercase slug (a-z, 0-9, ., _, -)');
  }
  if (!(CONFINEMENT_KINDS as readonly string[]).includes(bundle.execution.confinement)) {
    errors.push(`execution.confinement must be one of ${CONFINEMENT_KINDS.join(', ')}`);
  }
  const g = bundle.execution.guarantees;
  if (
    typeof g.confined !== 'boolean' ||
    typeof g.fenced !== 'boolean' ||
    typeof g.own_agent !== 'boolean'
  ) {
    errors.push('execution.guarantees boolean flags must be booleans');
  }
  if (g.confined && g.fenced) {
    errors.push('execution.guarantees cannot claim both confined and fenced');
  }
  if (g.own_agent && (g.confined || g.fenced)) {
    errors.push('execution.guarantees cannot claim confined or fenced for own_agent');
  }
  if (bundle.execution.executor_kind === 'own-agent' && !g.own_agent) {
    errors.push('execution.guarantees.own_agent must be true when executor_kind is own-agent');
  }
  if (bundle.execution.confinement === 'none' && (g.confined || g.fenced)) {
    errors.push('execution.guarantees cannot claim confined or fenced when confinement is none');
  }
  if (bundle.execution.confinement === 'agent-settings' && g.confined) {
    errors.push('execution.guarantees cannot claim confined when confinement is agent-settings');
  }
  if (bundle.execution.confinement === 'container' && g.fenced) {
    errors.push('execution.guarantees cannot claim fenced when confinement is container');
  }
  if (!g.confined && !g.fenced && g.passwords_hidden_count > 0) {
    errors.push('execution.guarantees.passwords_hidden_count must be 0 when run is neither confined nor fenced');
  }
  if (
    bundle.execution.initiated_by.github_login_hash !== null &&
    !SHA256_HEX.test(bundle.execution.initiated_by.github_login_hash)
  ) {
    errors.push('execution.initiated_by.github_login_hash must be a 64-character hex SHA-256 or null');
  }
  if (g.captures_by_fieldstation < 0 || !Number.isInteger(g.captures_by_fieldstation)) {
    errors.push('execution.guarantees.captures_by_fieldstation must be a non-negative integer');
  }
  if (g.passwords_hidden_count < 0 || !Number.isInteger(g.passwords_hidden_count)) {
    errors.push('execution.guarantees.passwords_hidden_count must be a non-negative integer');
  }
  if (bundle.risk_and_scope.depth !== null && !isReviewDepth(bundle.risk_and_scope.depth)) {
    errors.push('risk_and_scope.depth must be a valid ReviewDepth or null');
  }
  if (bundle.risk_and_scope.tier !== null && !isRiskTier(bundle.risk_and_scope.tier)) {
    errors.push('risk_and_scope.tier must be a valid RiskTier or null');
  }
  for (const [i, area] of bundle.risk_and_scope.matched_areas.entries()) {
    if (!isRiskTier(area.risk)) {
      errors.push(`risk_and_scope.matched_areas[${i}].risk must be a valid RiskTier`);
    }
  }
  for (const [i, c] of bundle.checks.entries()) {
    if (MENTION.test(c.id)) {
      errors.push(`checks[${i}].id must not contain @-mentions`);
    }
    if (!SHA256_HEX.test(c.text_hash)) {
      errors.push(`checks[${i}].text_hash must be a 64-character hex SHA-256`);
    }
    if (!(CHECK_SOURCES as readonly string[]).includes(c.source)) {
      errors.push(`checks[${i}].source must be one of ${CHECK_SOURCES.join(', ')}`);
    }
    if (c.outcome !== null && !(CHECK_OUTCOMES as readonly string[]).includes(c.outcome)) {
      errors.push(`checks[${i}].outcome must be one of ${CHECK_OUTCOMES.join(', ')} or null`);
    }
    if (c.basis !== null && !(CHECK_BASES as readonly string[]).includes(c.basis)) {
      errors.push(`checks[${i}].basis must be one of ${CHECK_BASES.join(', ')} or null`);
    }
    for (const [j, h] of c.evidence_hashes.entries()) {
      if (!SHA256_HEX.test(h)) {
        errors.push(`checks[${i}].evidence_hashes[${j}] must be a 64-character hex SHA-256`);
      }
    }
  }
  for (const [i, l] of bundle.limits.entries()) {
    if (MENTION.test(l.id)) {
      errors.push(`limits[${i}].id must not contain @-mentions`);
    }
    if (!SHA256_HEX.test(l.summary_hash)) {
      errors.push(`limits[${i}].summary_hash must be a 64-character hex SHA-256`);
    }
  }
  for (const [i, f] of bundle.findings.entries()) {
    if (MENTION.test(f.id) || (f.check_id !== null && MENTION.test(f.check_id))) {
      errors.push(`findings[${i}] identifiers must not contain @-mentions`);
    }
    if (!SHA256_HEX.test(f.title_hash)) {
      errors.push(`findings[${i}].title_hash must be a 64-character hex SHA-256`);
    }
    if (!(CHECK_BASES as readonly string[]).includes(f.basis)) {
      errors.push(`findings[${i}].basis must be one of ${CHECK_BASES.join(', ')}`);
    }
    for (const [j, h] of f.evidence_hashes.entries()) {
      if (!SHA256_HEX.test(h)) {
        errors.push(`findings[${i}].evidence_hashes[${j}] must be a 64-character hex SHA-256`);
      }
    }
    if (f.human_decision?.decided_by_actor != null && MENTION.test(f.human_decision.decided_by_actor)) {
      errors.push(`findings[${i}].human_decision.decided_by_actor must not contain @-mentions`);
    }
    if (f.human_decision?.dismissal_reason != null && MENTION.test(f.human_decision.dismissal_reason)) {
      errors.push(`findings[${i}].human_decision.dismissal_reason must not contain @-mentions`);
    }
  }
  if (bundle.integrity.redaction_enforced !== true) {
    errors.push('integrity.redaction_enforced must be true');
  }
  if (!SHA256_HEX.test(bundle.integrity.bundle_sha256)) {
    errors.push('integrity.bundle_sha256 must be a 64-character hex SHA-256');
  } else {
    const { integrity: _integrity, ...body } = bundle;
    const expected = bundleDigest(body, sha256Hex);
    if (expected !== bundle.integrity.bundle_sha256) {
      errors.push('integrity.bundle_sha256 does not match canonical bundle content');
    }
  }
  if (MENTION.test(bundle.execution.initiated_by.actor_id)) {
    errors.push('execution.initiated_by.actor_id must not contain @-mentions');
  }
  if (bundle.human_post?.posted_by_actor != null && MENTION.test(bundle.human_post.posted_by_actor)) {
    errors.push('human_post.posted_by_actor must not contain @-mentions');
  }
  if (bundle.human_post?.posted_sha != null && !FULL_SHA.test(bundle.human_post.posted_sha)) {
    errors.push('human_post.posted_sha must be a full 40-character lowercase SHA or null');
  }
  if (bundle.change.pr_head_served === true) {
    if (bundle.change.build_state !== 'known') {
      errors.push('change.pr_head_served cannot be true unless change.build_state is "known"');
    }
    if (bundle.change.checked_sha === null) {
      errors.push('change.pr_head_served cannot be true when change.checked_sha is null');
    } else if (bundle.change.head_sha !== null && bundle.change.checked_sha !== bundle.change.head_sha) {
      errors.push('change.pr_head_served cannot be true when change.checked_sha differs from change.head_sha');
    }
  }
  if (bundle.run.change_verified === true) {
    const hasUnreached = bundle.checks.some((c) => !checkReached(c));
    if (bundle.checks.length === 0 || hasUnreached) {
      errors.push('run.change_verified cannot be true when checks are empty, unreached, inferred, or own-tools');
    }
    if (bundle.run.end !== 'completed') {
      errors.push('run.change_verified cannot be true unless run.end is "completed"');
    }
    if (bundle.change.build_state !== 'known' || bundle.change.pr_head_served !== true) {
      errors.push('run.change_verified cannot be true unless change.build_state is "known" and change.pr_head_served is true');
    }
  }
  return errors;
}

/**
 * Grades a `fieldstation-evidence/1` bundle onto `@fieldstationsh/core`'s evidence
 * dimensions per `docs/architecture.md` Section 3.
 *
 * - Never self-authorizes requirements (`Authority` stays in core).
 * - Never upgrades local bundles to `established` provenance or `match-established` revision.
 * - Never auto-emits `human-confirmed-in-scope` sufficiency.
 */
export function gradeEvidenceBundle(
  bundle: VerificationEvidenceBundle,
  assessedHeadSha: string | null = bundle.change.head_sha,
  attestation: OperatorAttestation | null = null,
): BundleGrade {
  const reasons: string[] = [];

  // Hard Invariant #1: humans decide. A human-confirmed `fix` finding always yields
  // `reported-failure` even if an agent attempted to mark it withdrawn.
  const hasConfirmedFix = bundle.findings.some(
    (f) => f.human_decision?.validity === 'confirmed' && f.human_decision.plan === 'fix',
  );
  const hasFailedCheck = bundle.checks.some((c) => c.outcome === 'failed');

  let claim: Claim;
  if (hasConfirmedFix || hasFailedCheck) {
    claim = 'reported-failure';
    if (hasConfirmedFix) reasons.push('confirmed fix finding recorded');
    if (hasFailedCheck) reasons.push('one or more checks failed');
  } else {
    const hasUnreachedOrNonSeen = bundle.checks.some(
      (c) => c.outcome !== 'passed' || c.basis !== 'seen',
    );
    const blockedReasons: string[] = [];
    if (bundle.run.change_verified !== true) blockedReasons.push('change_verified is not true');
    if (bundle.change.build_state !== 'known') blockedReasons.push(`build_state is ${bundle.change.build_state}`);
    if (bundle.change.checked_sha === null) blockedReasons.push('checked_sha is null');
    if (bundle.change.pr_head_served !== true) blockedReasons.push('pr_head_served is not true');
    if (
      bundle.change.checked_sha !== null &&
      bundle.change.head_sha !== null &&
      bundle.change.checked_sha !== bundle.change.head_sha
    ) {
      blockedReasons.push('checked_sha differs from declared head_sha');
    }
    if (bundle.checks.length === 0) blockedReasons.push('no checks recorded');
    if (hasUnreachedOrNonSeen) blockedReasons.push('one or more checks are unreached, inferred, or own-tools');
    if (bundle.limits.length > 0) blockedReasons.push(`${bundle.limits.length} unresolved limit(s)`);

    if (blockedReasons.length > 0) {
      claim = 'blocked-or-not-assessed';
      reasons.push(...blockedReasons);
    } else {
      claim = 'reported-pass';
      reasons.push(`all ${bundle.checks.length} seen check(s) passed on served build`);
    }
  }

  const hasCaptureHashes =
    bundle.execution.guarantees.captures_by_fieldstation > 0 &&
    (bundle.checks.some((c) => c.evidence_hashes.length > 0) ||
      bundle.findings.some((f) => f.evidence_hashes.length > 0));
  const basis: EvidenceBasis = hasCaptureHashes
    ? 'artifact-with-claim'
    : bundle.checks.length > 0 || bundle.findings.length > 0
      ? 'assertion-only'
      : 'none';

  // Local laptop runs stay permanently `claimed` (SOC 2 CC8.1 aligned).
  // Only a CI-verified SSH attestation against governed `allowed_signers` bound to
  // the exact served head SHA may upgrade provenance to `established` (Hard Invariant #4).
  const ciAttested =
    bundle.change.pr_head_served === true &&
    bundle.change.build_state === 'known' &&
    bundle.change.checked_sha !== null &&
    bundle.change.checked_sha === assessedHeadSha &&
    isCiVerifiedAttestationForCommit(attestation, assessedHeadSha);
  const provenance: Provenance = ciAttested ? 'established' : 'claimed';
  if (ciAttested && attestation !== null) {
    reasons.push(`CI verified SSH attestation (${attestation.keyFingerprint})`);
  }

  let revision: RevisionApplicability;
  if (bundle.change.build_state === 'changed') {
    revision = 'mismatch-established';
    reasons.push('served build changed during verification run');
  } else if (
    bundle.change.checked_sha !== null &&
    assessedHeadSha !== null &&
    bundle.change.checked_sha !== assessedHeadSha
  ) {
    revision = 'mismatch-established';
    reasons.push(`checked_sha ${bundle.change.checked_sha.slice(0, 7)} differs from head ${assessedHeadSha.slice(0, 7)}`);
  } else {
    revision = 'unknown';
  }

  // Hard Invariant #1: models propose; humans decide.
  const sufficiency: Sufficiency = 'unknown';

  return { claim, basis, provenance, revision, sufficiency, reasons };
}

/**
 * Converts a validated `fieldstation-evidence/1` bundle into a `@fieldstationsh/core`
 * `EvidenceItem` suitable for recording in a PR ledger.
 */
export function evidenceBundleToCollectedItem(
  bundle: VerificationEvidenceBundle,
  options: BundleToEvidenceOptions = {},
): EvidenceItem {
  const grade = gradeEvidenceBundle(bundle);
  const outcome: EvidenceItem['outcome'] =
    grade.claim === 'reported-failure'
      ? 'failure'
      : grade.claim === 'reported-pass'
        ? 'success'
        : 'other';
  const { reached, of } = checksReached(bundle.checks);
  const passedSeen = bundle.checks.filter((c) => c.outcome === 'passed' && c.basis === 'seen').length;
  const depth = bundle.risk_and_scope.depth ?? 'standard';
  const guarantees = guaranteesLine(bundle.execution.guarantees);
  const summary =
    outcome === 'success'
      ? `Fieldstation local verify (${depth}): ${passedSeen}/${of} seen checks passed (${guarantees})`
      : outcome === 'failure'
        ? `Fieldstation local verify (${depth}): failure reported across ${reached}/${of} reached checks (${guarantees})`
        : `Fieldstation local verify (${depth}): not fully assessed (${reached}/${of} checks reached; ${grade.reasons[0] ?? 'incomplete'}) (${guarantees})`;

  return {
    type: 'evidence',
    id: options.id ?? `bundle-${bundle.run.id}`,
    kind: 'artifact',
    name: options.name ?? `fieldstation/verify:${depth}`,
    outcome,
    asserts: summary,
    run: {
      source: 'evidence-bundle',
      sha: bundle.change.checked_sha,
      buildState: bundle.change.build_state,
      prHeadServed: bundle.change.pr_head_served,
      bundleSchema: bundle.schema,
    },
    producer: {
      identifiedBy: 'uploader',
      name: `fieldstation-verifier:${bundle.execution.executor_kind}`,
      runner: 'external',
    },
    poster: null,
    locator: options.locator ?? `fieldstation-bundle://${bundle.run.id}/${bundle.integrity.bundle_sha256.slice(0, 12)}`,
    contentHash: bundle.integrity.bundle_sha256,
    at: { basis: 'producer-reported', time: bundle.exported_at },
    ...(options.attestation !== undefined ? { attestation: options.attestation } : {}),
  };
}
