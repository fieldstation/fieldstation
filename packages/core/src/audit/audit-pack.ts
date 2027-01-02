// Pure ES2024 SOC 2 CC8.1 audit-pack manifest and `actions/attest@v4` in-toto
// custom predicate schema, canonical builders, and structural validators.
//
// Zero `node:*`, crypto, DOM, or clock imports: all hashing and filesystem I/O
// live in `@fieldstationsh/github` and `@fieldstationsh/cli`.

import { isCiVerifiedAttestationForCommit } from '../attestation/signature.ts';
import { provenances, sufficiencies, type Provenance, type Sufficiency } from '../evidence/dimensions.ts';
import { summaryLabels, type SummaryLabel } from '../evidence/summary-label.ts';
import {
  UNKNOWN_COMMIT_VERIFICATION,
  type CommitVerification,
  type LandedRelation,
  type MergeMethod,
} from '../input/collected.ts';
import { attemptKeyOf } from '../ledger/attempts.ts';
import type { TypedEntry } from '../ledger/entries.ts';
import { canonicalize } from '../ledger/jcs.ts';
import type { Ledger } from '../ledger/ledger.ts';
import { auditorReport, dimensionNames, type DimensionName } from '../report/auditor-report.ts';
import { handoffBrief } from '../report/handoff-brief.ts';
import { handoffReport } from '../report/handoff-report.ts';
import { utcSeconds } from '../time/utc.ts';

export const AUDIT_PACK_MANIFEST_SCHEMA = 'fieldstation-audit-pack/1' as const;
export const AUDIT_PACK_PREDICATE_TYPE = 'https://fieldstation.sh/attestations/audit-pack/v1' as const;

export const AUDIT_PACK_FILES = [
  'ledger.jsonl',
  'brief.json',
  'auditor-report.md',
  'attestation-predicate.json',
] as const;

export type AuditPackFileName = (typeof AUDIT_PACK_FILES)[number];

export interface AuditPackFileDigest {
  readonly path: AuditPackFileName;
  readonly sha256: string;
  readonly bytes: number;
}

export interface AuditPackManifestBody {
  readonly schema: typeof AUDIT_PACK_MANIFEST_SCHEMA;
  readonly exported_at: string;
  readonly predicate_type: typeof AUDIT_PACK_PREDICATE_TYPE;
  readonly change: {
    readonly host: string;
    readonly owner: string;
    readonly repo: string;
    readonly number: number;
  };
  readonly state: 'open' | 'merged';
  readonly head_sha: string | null;
  readonly landed_sha: string | null;
  readonly ledger_head: {
    readonly seq: number;
    readonly hash: string;
  };
  readonly files: readonly AuditPackFileDigest[];
}

export interface AuditPackManifest extends AuditPackManifestBody {
  readonly integrity: {
    readonly manifest_sha256: string;
  };
}

export interface AuditPackObligationSummary {
  readonly id: string;
  readonly policy: string | null;
  readonly summary_label: SummaryLabel;
  readonly unresolved: readonly DimensionName[] | 'unknown';
  readonly provenance: Provenance | 'unknown';
  readonly sufficiency: Sufficiency | 'unknown';
}

/**
 * Zero-PII, zero-secret JSON predicate ready for `actions/attest@v4`
 * (`predicate-type: https://fieldstation.sh/attestations/audit-pack/v1`) and
 * SOC 2 CC8.1 change-management audit sampling.
 */
export interface AuditPackPredicate {
  readonly schema: typeof AUDIT_PACK_PREDICATE_TYPE;
  readonly generated_at: string;
  readonly change: {
    readonly host: string;
    readonly owner: string;
    readonly repo: string;
    readonly number: number;
  };
  readonly state: 'open' | 'merged';
  readonly ledger: {
    readonly entry_count: number;
    readonly head_seq: number;
    readonly head_hash: string;
    readonly sha256: string;
  };
  readonly revision: {
    readonly head_sha: string | null;
    readonly head_signature: CommitVerification;
    readonly landed: {
      readonly sha: string;
      readonly method: MergeMethod;
      readonly relation: LandedRelation;
      readonly signature: CommitVerification;
    } | null;
  };
  readonly segregation_of_duties: {
    readonly independent_human_approval: 'yes' | 'no' | 'unknown';
    readonly standing_approvals_for_head: number;
    readonly independent_human_approvers: number;
    readonly author_or_prompter_only: boolean;
    readonly all_ai_approvals: boolean;
  };
  readonly ci_gates: {
    readonly status: 'stated' | 'unknown';
    readonly total: number;
    readonly passed: number;
    readonly failed: number;
    readonly pending: number;
    readonly other: number;
  };
  readonly obligations: {
    readonly status: 'stated' | 'none' | 'unknown';
    readonly total: number;
    readonly resolved: number;
    readonly unresolved: number;
    readonly items: readonly AuditPackObligationSummary[];
  };
  readonly behavioral_verification: {
    readonly bundles_recorded: number;
    readonly ci_verified_bundles: number;
    readonly local_claimed_bundles: number;
    readonly latest_outcome: 'success' | 'failure' | 'other' | 'none';
  };
  readonly not_known_count: number;
  readonly attention_ids: readonly string[];
}

const SHA_40_RE = /^[0-9a-f]{40}$/;
const SHA_64_RE = /^[0-9a-f]{64}$/;
export const SAFE_CHANGE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

const MANIFEST_BODY_KEYS = [
  'schema',
  'exported_at',
  'predicate_type',
  'change',
  'state',
  'head_sha',
  'landed_sha',
  'ledger_head',
  'files',
] as const;

const MANIFEST_KEYS = [...MANIFEST_BODY_KEYS, 'integrity'] as const;
const CHANGE_KEYS = ['host', 'owner', 'repo', 'number'] as const;
const FILE_DIGEST_KEYS = ['path', 'sha256', 'bytes'] as const;
const LEDGER_HEAD_KEYS = ['seq', 'hash'] as const;

const PREDICATE_KEYS = [
  'schema',
  'generated_at',
  'change',
  'state',
  'ledger',
  'revision',
  'segregation_of_duties',
  'ci_gates',
  'obligations',
  'behavioral_verification',
  'not_known_count',
  'attention_ids',
] as const;

const MERGE_METHODS: readonly MergeMethod[] = ['fast-forward', 'merge', 'squash', 'rebase', 'unknown'];
const LANDED_RELATIONS: readonly LandedRelation[] = [
  'same-commit',
  'patch-equivalent-established',
  'differs-established',
  'unknown',
];
const BUNDLE_OUTCOMES = ['success', 'failure', 'other', 'none'] as const;

function hasExactKeys(obj: Record<string, unknown>, allowed: readonly string[]): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== allowed.length) return false;
  return allowed.every((k) => Object.prototype.hasOwnProperty.call(obj, k));
}

function isNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0;
}

function isValidCommitVerification(raw: unknown): boolean {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return false;
  const o = raw as Record<string, unknown>;
  if (!hasExactKeys(o, ['verified', 'reason'])) return false;
  if (o.verified !== true && o.verified !== false && o.verified !== 'unknown') return false;
  if (typeof o.reason !== 'string' || o.reason.length === 0 || /[\x00-\x1f\x7f]/.test(o.reason)) return false;
  return true;
}

function isValidChangeObj(raw: unknown): boolean {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return false;
  const ch = raw as Record<string, unknown>;
  return (
    hasExactKeys(ch, CHANGE_KEYS) &&
    typeof ch.host === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.host) &&
    typeof ch.owner === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.owner) &&
    typeof ch.repo === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.repo) &&
    typeof ch.number === 'number' &&
    Number.isInteger(ch.number) &&
    ch.number >= 1
  );
}

interface ApprovalForSod {
  readonly stands: boolean;
  readonly forHeadState: 'yes' | 'no' | 'unknown';
  readonly human: 'yes' | 'no' | 'unknown';
  readonly ai: 'yes' | 'no' | 'unknown';
  readonly independence: 'independent' | 'not-independent' | 'unknown';
}

function computeSegregationOfDuties(
  approvalsStatus: 'stated' | 'none' | 'unknown',
  hasApprovalsGap: boolean,
  headSha: string | null,
  approvals: readonly ApprovalForSod[],
): AuditPackPredicate['segregation_of_duties'] {
  if (approvalsStatus === 'unknown' || headSha === null) {
    return {
      independent_human_approval: 'unknown',
      standing_approvals_for_head: 0,
      independent_human_approvers: 0,
      author_or_prompter_only: false,
      all_ai_approvals: false,
    };
  }

  const confirmedForHead = approvals.filter((a) => a.stands && a.forHeadState === 'yes');
  const uncertainForHead = approvals.filter((a) => a.stands && a.forHeadState === 'unknown');
  const independentHuman = confirmedForHead.filter(
    (a) => a.human === 'yes' && a.independence === 'independent',
  );

  // Hard Invariant #2: never coerce an unestablished approval or unread reviews gap into `'no'`.
  const hasPotentiallyIndependentHuman =
    hasApprovalsGap ||
    confirmedForHead.some((a) => a.human !== 'no' && a.independence !== 'not-independent') ||
    uncertainForHead.some((a) => a.human !== 'no' && a.independence !== 'not-independent');

  const independentHumanApproval: 'yes' | 'no' | 'unknown' =
    independentHuman.length > 0
      ? 'yes'
      : hasPotentiallyIndependentHuman
        ? 'unknown'
        : 'no';

  const authorOrPrompterOnly =
    confirmedForHead.length > 0 && confirmedForHead.every((a) => a.independence === 'not-independent');
  const allAiApprovals =
    confirmedForHead.length > 0 && confirmedForHead.every((a) => a.ai === 'yes');

  return {
    independent_human_approval: independentHumanApproval,
    standing_approvals_for_head: confirmedForHead.length,
    independent_human_approvers: independentHuman.length,
    author_or_prompter_only: authorOrPrompterOnly,
    all_ai_approvals: allAiApprovals,
  };
}

function summarizeBehavioralBundles(
  entries: readonly TypedEntry[],
  assessedSha: string | null,
  excludedIds: ReadonlySet<string>,
): AuditPackPredicate['behavioral_verification'] {
  const retractedIds = new Set<string>();
  for (const e of entries) {
    if (e.kind === 'correction' && !excludedIds.has(e.id)) {
      retractedIds.add(e.corrects.id);
    }
  }

  const activeBundles = entries.filter(
    (e): e is TypedEntry<'evidence'> =>
      e.kind === 'evidence' &&
      e.run.source === 'evidence-bundle' &&
      !retractedIds.has(e.id) &&
      !excludedIds.has(e.id),
  );

  let ciVerified = 0;
  let localClaimed = 0;
  let latestCurrentOutcome: 'success' | 'failure' | 'other' | 'none' = 'none';

  for (const b of activeBundles) {
    if (b.run.source !== 'evidence-bundle') continue;
    const isCurrentHeadServed =
      assessedSha !== null &&
      b.run.sha === assessedSha &&
      b.run.buildState === 'known' &&
      b.run.prHeadServed === true;

    if (isCurrentHeadServed && isCiVerifiedAttestationForCommit(b.attestation, assessedSha)) {
      ciVerified++;
    } else {
      localClaimed++;
    }

    // Hard Invariant #3: only a bundle observed on the exact assessed head commit may report current `latest_outcome`.
    if (isCurrentHeadServed) {
      latestCurrentOutcome = b.outcome;
    }
  }

  return {
    bundles_recorded: activeBundles.length,
    ci_verified_bundles: ciVerified,
    local_claimed_bundles: localClaimed,
    latest_outcome: latestCurrentOutcome,
  };
}

/**
 * Computes a deterministic, zero-PII SOC 2 CC8.1 audit-pack predicate from a
 * verified PR `Ledger` (open or merged), suitable for `actions/attest@v4`.
 */
export function buildAuditPackPredicate(
  ledger: Ledger,
  options: {
    readonly ledgerSha256: string;
    readonly generatedAt: string;
  },
): AuditPackPredicate {
  if (!SHA_64_RE.test(options.ledgerSha256)) {
    throw new Error('ledgerSha256 must be a 64-char lowercase hex SHA-256 digest');
  }
  if (utcSeconds(options.generatedAt) === null) {
    throw new Error(`generatedAt must be a UTC ISO-8601 timestamp (got ${JSON.stringify(options.generatedAt)})`);
  }
  if (ledger.entries.length === 0) {
    throw new Error('Cannot build an audit-pack predicate from an empty ledger');
  }

  const typed = ledger.entries as unknown as readonly TypedEntry[];
  const lastEntry = ledger.entries[ledger.entries.length - 1]!;
  const isMerged = typed.some((e) => e.kind === 'merge');

  if (!isMerged) {
    const report = handoffReport(ledger);
    const brief = handoffBrief(report);
    const headSha = brief.head;
    const headSig =
      report.answers.underReview.status === 'stated' && report.answers.underReview.facts.commit !== null
        ? report.answers.underReview.facts.commit.verification
        : UNKNOWN_COMMIT_VERIFICATION;

    const approvals: ApprovalForSod[] =
      report.answers.approvals.status === 'stated'
        ? report.answers.approvals.facts.approvals.map((a) => ({
            stands: a.stands,
            forHeadState: a.forHead.value,
            human: a.human.value,
            ai: a.ai.value,
            independence: a.independence.value,
          }))
        : [];
    const sod = computeSegregationOfDuties(
    report.answers.approvals.status,
    report.gaps.approvals.length > 0,
    headSha,
    approvals,
  );

    let passed = 0;
    let failed = 0;
    let pending = 0;
    let other = 0;
    if (brief.ci.status === 'stated') {
      for (const c of brief.ci.checks) {
        if (c.latest === 'success') passed++;
        else if (c.latest === 'failure') failed++;
        else if (c.latest === 'pending') pending++;
        else other++;
      }
    }

    const headObligations =
      report.answers.evidenceAtHead.status === 'stated' ? report.answers.evidenceAtHead.facts.obligations : [];
    const stateByOb = new Map(headObligations.map((o) => [o.obligation, o] as const));
    const items: AuditPackObligationSummary[] =
      brief.required.status === 'stated'
        ? [...brief.required.obligations]
            .map((o): AuditPackObligationSummary => {
              const st = stateByOb.get(o.obligation);
              return {
                id: o.obligation,
                policy: o.policy,
                summary_label: st?.label ?? 'unknown',
                unresolved: o.unresolved,
                provenance: st?.dimensions.provenance ?? 'unknown',
                sufficiency: st?.dimensions.sufficiency ?? 'unknown',
              };
            })
            .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
        : [];
    const unresolvedCount = items.filter((o) => o.unresolved === 'unknown' || o.unresolved.length > 0).length;

    return {
      schema: AUDIT_PACK_PREDICATE_TYPE,
      generated_at: options.generatedAt,
      change: {
        host: report.change.host,
        owner: report.change.owner,
        repo: report.change.repo,
        number: report.change.number,
      },
      state: 'open',
      ledger: {
        entry_count: ledger.entries.length,
        head_seq: lastEntry.seq,
        head_hash: lastEntry.hash,
        sha256: options.ledgerSha256,
      },
      revision: {
        head_sha: headSha,
        head_signature: headSig,
        landed: null,
      },
      segregation_of_duties: sod,
      ci_gates: {
        status: brief.ci.status,
        total: passed + failed + pending + other,
        passed,
        failed,
        pending,
        other,
      },
      obligations: {
        status: brief.required.status,
        total: items.length,
        resolved: items.length - unresolvedCount,
        unresolved: unresolvedCount,
        items,
      },
      behavioral_verification: summarizeBehavioralBundles(typed, headSha, new Set()),
      not_known_count: brief.notKnown.length,
      attention_ids: brief.attention.map((a) => a.id),
    };
  }

  // Merged PR: compute strictly from the post-merge AuditorReport.
  const report = auditorReport(ledger);
  const changed = report.answers.changed.status === 'stated' ? report.answers.changed.facts : null;
  const headSha = changed?.mergedHead ?? null;
  const headSig =
    changed !== null && headSha !== null
      ? (changed.revisions.find((r) => r.sha === headSha)?.verification ?? UNKNOWN_COMMIT_VERIFICATION)
      : UNKNOWN_COMMIT_VERIFICATION;
  const landed =
    changed === null
      ? null
      : {
          sha: changed.landed.sha,
          method: changed.landed.method,
          relation: changed.landed.relation,
          signature:
            changed.revisions.find((r) => r.sha === changed.landed.sha)?.verification ?? UNKNOWN_COMMIT_VERIFICATION,
        };

  const approvals: ApprovalForSod[] =
    report.answers.approvals.status === 'stated'
      ? report.answers.approvals.facts.approvals.map((a) => ({
          stands: a.stands,
          forHeadState:
            headSha === null
              ? 'unknown'
              : a.revision !== headSha
                ? 'no'
                : a.commitPresence.established
                  ? 'yes'
                  : 'unknown',
          human: a.human.value,
          ai: a.ai.value,
          independence: a.independence.value,
        }))
      : [];
  const sod = computeSegregationOfDuties(
    report.answers.approvals.status,
    report.gaps.approvals.length > 0,
    headSha,
    approvals,
  );

  // Exclude post-merge evidence from at-merge CI gates and behavioral bundles (ADR 0008).
  const unresFacts = report.answers.unresolved.status === 'stated' ? report.answers.unresolved.facts : null;
  const afterMergeIds = new Set<string>((unresFacts?.afterMerge ?? []).map((i) => i.id));
  const retractedIds = new Set<string>();
  for (const e of typed) {
    if (e.kind === 'correction' && !afterMergeIds.has(e.id)) {
      retractedIds.add(e.corrects.id);
    }
  }

  // CI gates on mergedHead grouped via canonical `attemptKeyOf` (never collapsing distinct suites sharing a job name).
  const evFacts = report.answers.evidenceAtApproval.status === 'stated' ? report.answers.evidenceAtApproval.facts : null;
  let ciStatus: 'stated' | 'unknown' = 'unknown';
  let passed = 0;
  let failed = 0;
  let pending = 0;
  let other = 0;
  if (evFacts !== null && headSha !== null) {
    ciStatus = 'stated';
    const latestByCheck = new Map<string, 'success' | 'failure' | 'pending' | 'other'>();
    for (const ev of evFacts.evidence) {
      if (afterMergeIds.has(ev.id) || retractedIds.has(ev.id)) continue;
      if (ev.run.source === 'evidence-bundle') continue;
      const sha =
        ev.ranOn.basis === 'platform-reported' || ev.ranOn.basis === 'poster-stated'
          ? ev.ranOn.sha
          : ev.ranOn.basis === 'merge-of-head'
            ? ev.ranOn.head
            : null;
      if (sha !== headSha) continue;
      const key = attemptKeyOf({ name: ev.name, run: ev.run }) ?? `id:${ev.id}`;
      const out: 'success' | 'failure' | 'pending' | 'other' =
        ev.outcome === 'success'
          ? 'success'
          : ev.outcome === 'failure'
            ? 'failure'
            : ev.run.source === 'status' && ev.run.state === 'pending'
              ? 'pending'
              : 'other';
      latestByCheck.set(key, out);
    }
    for (const out of latestByCheck.values()) {
      if (out === 'success') passed++;
      else if (out === 'failure') failed++;
      else if (out === 'pending') pending++;
      else other++;
    }
  }

  const reqFacts = report.answers.required.status === 'stated' ? report.answers.required.facts : null;
  const unresByOb = new Map((unresFacts?.obligations ?? []).map((o) => [o.obligation, o] as const));
  const items: AuditPackObligationSummary[] =
    reqFacts !== null
      ? reqFacts.obligations
          .map((o): AuditPackObligationSummary => {
            const u = unresByOb.get(o.id);
            return {
              id: o.id,
              policy: o.policy?.id ?? null,
              summary_label: u?.label ?? 'unknown',
              unresolved: u?.unresolved ?? 'unknown',
              provenance: u?.dimensions.provenance ?? 'unknown',
              sufficiency: u?.dimensions.sufficiency ?? 'unknown',
            };
          })
          .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      : [];
  const unresolvedCount = items.filter((o) => o.unresolved === 'unknown' || o.unresolved.length > 0).length;

  // Deduplicate gaps by request key and include non-gap unknowns (consistent with brief-format.ts).
  const uniqueGaps = new Set<string>();
  for (const list of Object.values(report.gaps)) {
    for (const g of list) uniqueGaps.add(g.request);
  }
  let nonGapUnknowns = 0;
  for (const ans of Object.values(report.answers)) {
    if (ans.status === 'unknown') nonGapUnknowns++;
  }
  for (const f of report.flags) {
    if (f.state === 'undetermined') nonGapUnknowns++;
  }
  if (landed?.relation === 'unknown') nonGapUnknowns++;
  for (const p of report.policies) {
    if (p.applies.value === 'unknown') nonGapUnknowns++;
  }

  const attentionIds = [
    ...report.flags.map((f) => f.id),
    ...(uniqueGaps.size > 0 ? ['unread-sources'] : []),
    ...(landed?.relation === 'differs-established' ? ['landed-differs'] : []),
  ];

  return {
    schema: AUDIT_PACK_PREDICATE_TYPE,
    generated_at: options.generatedAt,
    change: {
      host: report.change.host,
      owner: report.change.owner,
      repo: report.change.repo,
      number: report.change.number,
    },
    state: 'merged',
    ledger: {
      entry_count: ledger.entries.length,
      head_seq: lastEntry.seq,
      head_hash: lastEntry.hash,
      sha256: options.ledgerSha256,
    },
    revision: {
      head_sha: headSha,
      head_signature: headSig,
      landed,
    },
    segregation_of_duties: sod,
    ci_gates: {
      status: ciStatus,
      total: passed + failed + pending + other,
      passed,
      failed,
      pending,
      other,
    },
    obligations: {
      status: report.answers.required.status,
      total: items.length,
      resolved: items.length - unresolvedCount,
      unresolved: unresolvedCount,
      items,
    },
    behavioral_verification: summarizeBehavioralBundles(typed, headSha, afterMergeIds),
    not_known_count: uniqueGaps.size + nonGapUnknowns,
    attention_ids: attentionIds,
  };
}

/** Seals an `AuditPackManifestBody` by computing its canonical JCS SHA-256 digest. */
export function sealAuditPackManifest(
  body: AuditPackManifestBody,
  sha256Hex: (text: string) => string,
): AuditPackManifest {
  const manifestSha256 = sha256Hex(canonicalize(body));
  return {
    ...body,
    integrity: { manifest_sha256: manifestSha256 },
  };
}

/** Validates an untrusted `manifest.json` object and its `manifest_sha256` digest. */
export function validateAuditPackManifest(
  raw: unknown,
  sha256Hex: (text: string) => string,
): string[] {
  const problems: string[] = [];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return ['manifest: expected a JSON object'];
  }
  const o = raw as Record<string, unknown>;
  if (!hasExactKeys(o, MANIFEST_KEYS)) {
    problems.push('manifest: unexpected or missing top-level fields');
    return problems;
  }
  if (o.schema !== AUDIT_PACK_MANIFEST_SCHEMA) {
    problems.push(`manifest.schema: expected ${AUDIT_PACK_MANIFEST_SCHEMA}`);
  }
  if (o.predicate_type !== AUDIT_PACK_PREDICATE_TYPE) {
    problems.push(`manifest.predicate_type: expected ${AUDIT_PACK_PREDICATE_TYPE}`);
  }
  if (typeof o.exported_at !== 'string' || utcSeconds(o.exported_at) === null) {
    problems.push('manifest.exported_at: expected UTC ISO-8601 timestamp');
  }
  if (o.state !== 'open' && o.state !== 'merged') {
    problems.push('manifest.state: expected "open" or "merged"');
  }
  if (o.head_sha !== null && (typeof o.head_sha !== 'string' || !SHA_40_RE.test(o.head_sha))) {
    problems.push('manifest.head_sha: expected null or 40-char lowercase hex SHA');
  }
  if (o.landed_sha !== null && (typeof o.landed_sha !== 'string' || !SHA_40_RE.test(o.landed_sha))) {
    problems.push('manifest.landed_sha: expected null or 40-char lowercase hex SHA');
  }
  if (o.state === 'open' && o.landed_sha !== null) {
    problems.push('manifest.landed_sha: must be null when state is "open"');
  }

  if (!isValidChangeObj(o.change)) {
    problems.push('manifest.change: malformed change identifier');
  }

  const lh = o.ledger_head as Record<string, unknown> | null;
  if (
    typeof lh !== 'object' ||
    lh === null ||
    Array.isArray(lh) ||
    !hasExactKeys(lh, LEDGER_HEAD_KEYS) ||
    typeof lh.seq !== 'number' ||
    !Number.isInteger(lh.seq) ||
    lh.seq < 1 ||
    typeof lh.hash !== 'string' ||
    !SHA_64_RE.test(lh.hash)
  ) {
    problems.push('manifest.ledger_head: expected { seq >= 1, hash: 64-hex }');
  }

  if (!Array.isArray(o.files)) {
    problems.push('manifest.files: expected an array');
  } else {
    const seenPaths = new Set<string>();
    for (let i = 0; i < o.files.length; i++) {
      const f = o.files[i] as Record<string, unknown> | null;
      if (
        typeof f !== 'object' ||
        f === null ||
        Array.isArray(f) ||
        !hasExactKeys(f, FILE_DIGEST_KEYS)
      ) {
        problems.push(`manifest.files[${i}]: malformed file digest entry`);
        continue;
      }
      if (typeof f.path !== 'string' || !(AUDIT_PACK_FILES as readonly string[]).includes(f.path)) {
        problems.push(`manifest.files[${i}].path: unsupported audit-pack file ${String(f.path)}`);
      } else if (seenPaths.has(f.path)) {
        problems.push(`manifest.files[${i}].path: duplicate entry ${f.path}`);
      } else {
        seenPaths.add(f.path);
      }
      if (typeof f.sha256 !== 'string' || !SHA_64_RE.test(f.sha256)) {
        problems.push(`manifest.files[${i}].sha256: expected 64-char hex SHA-256`);
      }
      if (!isNonNegInt(f.bytes)) {
        problems.push(`manifest.files[${i}].bytes: expected non-negative integer`);
      }
    }
    for (const required of AUDIT_PACK_FILES) {
      if (!seenPaths.has(required)) {
        problems.push(`manifest.files: missing required entry ${required}`);
      }
    }
  }

  const integ = o.integrity as Record<string, unknown> | null;
  if (
    typeof integ !== 'object' ||
    integ === null ||
    Array.isArray(integ) ||
    !hasExactKeys(integ, ['manifest_sha256']) ||
    typeof integ.manifest_sha256 !== 'string' ||
    !SHA_64_RE.test(integ.manifest_sha256)
  ) {
    problems.push('manifest.integrity: expected { manifest_sha256: 64-hex }');
  } else if (problems.length === 0) {
    const body: AuditPackManifestBody = {
      schema: o.schema as typeof AUDIT_PACK_MANIFEST_SCHEMA,
      exported_at: o.exported_at as string,
      predicate_type: o.predicate_type as typeof AUDIT_PACK_PREDICATE_TYPE,
      change: o.change as AuditPackManifestBody['change'],
      state: o.state as 'open' | 'merged',
      head_sha: o.head_sha as string | null,
      landed_sha: o.landed_sha as string | null,
      ledger_head: o.ledger_head as AuditPackManifestBody['ledger_head'],
      files: o.files as AuditPackManifestBody['files'],
    };
    try {
      const expected = sha256Hex(canonicalize(body));
      if (expected !== integ.manifest_sha256) {
        problems.push(
          `manifest.integrity.manifest_sha256: digest mismatch (expected ${expected}, got ${integ.manifest_sha256})`,
        );
      }
    } catch (e) {
      problems.push(`manifest: canonicalization failed (${e instanceof Error ? e.message : String(e)})`);
    }
  }

  return problems;
}

/** Validates an untrusted `attestation-predicate.json` object structurally across all 12 sections. */
export function validateAuditPackPredicate(raw: unknown): string[] {
  const problems: string[] = [];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return ['predicate: expected a JSON object'];
  }
  const o = raw as Record<string, unknown>;
  if (!hasExactKeys(o, PREDICATE_KEYS)) {
    problems.push('predicate: unexpected or missing top-level fields');
    return problems;
  }
  if (o.schema !== AUDIT_PACK_PREDICATE_TYPE) {
    problems.push(`predicate.schema: expected ${AUDIT_PACK_PREDICATE_TYPE}`);
  }
  if (typeof o.generated_at !== 'string' || utcSeconds(o.generated_at) === null) {
    problems.push('predicate.generated_at: expected UTC ISO-8601 timestamp');
  }
  if (o.state !== 'open' && o.state !== 'merged') {
    problems.push('predicate.state: expected "open" or "merged"');
  }
  if (!isValidChangeObj(o.change)) {
    problems.push('predicate.change: malformed change identifier');
  }

  const led = o.ledger as Record<string, unknown> | null;
  if (
    typeof led !== 'object' ||
    led === null ||
    Array.isArray(led) ||
    !hasExactKeys(led, ['entry_count', 'head_seq', 'head_hash', 'sha256']) ||
    typeof led.entry_count !== 'number' ||
    !Number.isInteger(led.entry_count) ||
    led.entry_count < 1 ||
    typeof led.head_seq !== 'number' ||
    !Number.isInteger(led.head_seq) ||
    led.head_seq < 1 ||
    typeof led.head_hash !== 'string' ||
    !SHA_64_RE.test(led.head_hash) ||
    typeof led.sha256 !== 'string' ||
    !SHA_64_RE.test(led.sha256)
  ) {
    problems.push('predicate.ledger: malformed ledger summary');
  }

  const rev = o.revision as Record<string, unknown> | null;
  if (
    typeof rev !== 'object' ||
    rev === null ||
    Array.isArray(rev) ||
    !hasExactKeys(rev, ['head_sha', 'head_signature', 'landed'])
  ) {
    problems.push('predicate.revision: malformed revision summary');
  } else {
    if (rev.head_sha !== null && (typeof rev.head_sha !== 'string' || !SHA_40_RE.test(rev.head_sha))) {
      problems.push('predicate.revision.head_sha: expected null or 40-char hex SHA');
    }
    if (!isValidCommitVerification(rev.head_signature)) {
      problems.push('predicate.revision.head_signature: malformed commit verification');
    }
    if (rev.landed !== null) {
      if (o.state === 'open') {
        problems.push('predicate.revision.landed: must be null when state is "open"');
      }
      const l = rev.landed as Record<string, unknown> | null;
      if (
        typeof l !== 'object' ||
        l === null ||
        Array.isArray(l) ||
        !hasExactKeys(l, ['sha', 'method', 'relation', 'signature']) ||
        typeof l.sha !== 'string' ||
        !SHA_40_RE.test(l.sha) ||
        !(MERGE_METHODS as readonly unknown[]).includes(l.method) ||
        !(LANDED_RELATIONS as readonly unknown[]).includes(l.relation) ||
        !isValidCommitVerification(l.signature)
      ) {
        problems.push('predicate.revision.landed: malformed landed commit summary');
      }
    }
  }

  const sod = o.segregation_of_duties as Record<string, unknown> | null;
  if (
    typeof sod !== 'object' ||
    sod === null ||
    Array.isArray(sod) ||
    !hasExactKeys(sod, [
      'independent_human_approval',
      'standing_approvals_for_head',
      'independent_human_approvers',
      'author_or_prompter_only',
      'all_ai_approvals',
    ]) ||
    (sod.independent_human_approval !== 'yes' &&
      sod.independent_human_approval !== 'no' &&
      sod.independent_human_approval !== 'unknown') ||
    !isNonNegInt(sod.standing_approvals_for_head) ||
    !isNonNegInt(sod.independent_human_approvers) ||
    typeof sod.author_or_prompter_only !== 'boolean' ||
    typeof sod.all_ai_approvals !== 'boolean'
  ) {
    problems.push('predicate.segregation_of_duties: malformed segregation-of-duties summary');
  }

  const ci = o.ci_gates as Record<string, unknown> | null;
  if (
    typeof ci !== 'object' ||
    ci === null ||
    Array.isArray(ci) ||
    !hasExactKeys(ci, ['status', 'total', 'passed', 'failed', 'pending', 'other']) ||
    (ci.status !== 'stated' && ci.status !== 'unknown') ||
    !isNonNegInt(ci.total) ||
    !isNonNegInt(ci.passed) ||
    !isNonNegInt(ci.failed) ||
    !isNonNegInt(ci.pending) ||
    !isNonNegInt(ci.other) ||
    ci.total !== ci.passed + ci.failed + ci.pending + ci.other
  ) {
    problems.push('predicate.ci_gates: malformed CI gate summary');
  }

  const obs = o.obligations as Record<string, unknown> | null;
  if (
    typeof obs !== 'object' ||
    obs === null ||
    Array.isArray(obs) ||
    !hasExactKeys(obs, ['status', 'total', 'resolved', 'unresolved', 'items']) ||
    (obs.status !== 'stated' && obs.status !== 'none' && obs.status !== 'unknown') ||
    !isNonNegInt(obs.total) ||
    !isNonNegInt(obs.resolved) ||
    !isNonNegInt(obs.unresolved) ||
    obs.total !== obs.resolved + obs.unresolved ||
    !Array.isArray(obs.items) ||
    obs.items.length !== obs.total
  ) {
    problems.push('predicate.obligations: malformed obligations summary');
  } else {
    for (let i = 0; i < obs.items.length; i++) {
      const item = obs.items[i] as Record<string, unknown> | null;
      if (
        typeof item !== 'object' ||
        item === null ||
        Array.isArray(item) ||
        !hasExactKeys(item, ['id', 'policy', 'summary_label', 'unresolved', 'provenance', 'sufficiency']) ||
        typeof item.id !== 'string' ||
        item.id.length === 0 ||
        (item.policy !== null && typeof item.policy !== 'string') ||
        !(summaryLabels as readonly unknown[]).includes(item.summary_label) ||
        (item.unresolved !== 'unknown' &&
          (!Array.isArray(item.unresolved) ||
            !item.unresolved.every((d) => (dimensionNames as readonly unknown[]).includes(d)))) ||
        !(provenances as readonly unknown[]).includes(item.provenance) ||
        !(sufficiencies as readonly unknown[]).includes(item.sufficiency)
      ) {
        problems.push(`predicate.obligations.items[${i}]: malformed obligation item`);
      }
    }
  }

  const bv = o.behavioral_verification as Record<string, unknown> | null;
  if (
    typeof bv !== 'object' ||
    bv === null ||
    Array.isArray(bv) ||
    !hasExactKeys(bv, ['bundles_recorded', 'ci_verified_bundles', 'local_claimed_bundles', 'latest_outcome']) ||
    !isNonNegInt(bv.bundles_recorded) ||
    !isNonNegInt(bv.ci_verified_bundles) ||
    !isNonNegInt(bv.local_claimed_bundles) ||
    bv.bundles_recorded !== bv.ci_verified_bundles + bv.local_claimed_bundles ||
    !(BUNDLE_OUTCOMES as readonly unknown[]).includes(bv.latest_outcome)
  ) {
    problems.push('predicate.behavioral_verification: malformed behavioral verification summary');
  }

  if (!isNonNegInt(o.not_known_count)) {
    problems.push('predicate.not_known_count: expected non-negative integer');
  }
  if (!Array.isArray(o.attention_ids) || !o.attention_ids.every((id) => typeof id === 'string')) {
    problems.push('predicate.attention_ids: expected string array');
  }
  return problems;
}
