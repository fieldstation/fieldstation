// Pure ES2024 multi-PR / release-window SOC 2 CC8.1 audit-pack manifest,
// rollup summary, Markdown renderer, and `actions/attest@v4` in-toto custom
// predicate schema, canonical builders, and structural validators.
//
// Zero `node:*`, crypto, DOM, Date, localeCompare, or clock imports: all hashing
// and filesystem I/O live in `@fieldstationsh/github` and `@fieldstationsh/cli`.

import type { ChangeId, LandedRelation } from '../input/collected.ts';
import { canonicalize } from '../ledger/jcs.ts';
import { utcSeconds } from '../time/utc.ts';
import {
  SAFE_CHANGE_SEGMENT_RE,
  type AuditPackManifest,
  type AuditPackPredicate,
} from './audit-pack.ts';

export const AUDIT_WINDOW_MANIFEST_SCHEMA = 'fieldstation-audit-window/1' as const;
export const AUDIT_WINDOW_SUMMARY_SCHEMA = 'fieldstation-audit-window-summary/1' as const;
export const AUDIT_WINDOW_PREDICATE_TYPE = 'https://fieldstation.sh/attestations/audit-window/v1' as const;

export const AUDIT_WINDOW_TOP_FILES = [
  'summary.json',
  'summary.md',
  'attestation-predicate.json',
] as const;

export type AuditWindowTopFileName = (typeof AUDIT_WINDOW_TOP_FILES)[number];
export type AuditWindowStateFilter = 'all' | 'open' | 'merged';

export interface AuditWindowScope {
  readonly repo: string | null;
  readonly state: AuditWindowStateFilter;
  readonly since: string | null;
  readonly until: string | null;
}

export interface AuditWindowFileDigest {
  readonly path: string;
  readonly sha256: string;
  readonly bytes: number;
}

export interface AuditWindowPrSummary {
  readonly change: {
    readonly host: string;
    readonly owner: string;
    readonly repo: string;
    readonly number: number;
  };
  readonly path: string;
  readonly state: 'open' | 'merged';
  readonly window_timestamp: string;
  readonly head_sha: string | null;
  readonly landed_sha: string | null;
  readonly landed_relation: LandedRelation | null;
  readonly ledger_head: {
    readonly seq: number;
    readonly hash: string;
  };
  readonly pack_manifest_sha256: string;
  readonly independent_human_approval: 'yes' | 'no' | 'unknown';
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
  };
  readonly behavioral_verification: {
    readonly bundles_recorded: number;
    readonly ci_verified_bundles: number;
    readonly local_claimed_bundles: number;
  };
  readonly not_known_count: number;
  readonly attention_count: number;
}

export interface AuditWindowRollup {
  readonly total_prs: number;
  readonly merged_prs: number;
  readonly open_prs: number;
  readonly independent_human_approved_prs: number;
  readonly non_independent_or_unapproved_prs: number;
  readonly unknown_approval_prs: number;
  readonly landed_verified_prs: number;
  readonly landed_differs_prs: number;
  readonly landed_unknown_prs: number;
  readonly ci_all_passed_prs: number;
  readonly ci_with_failures_prs: number;
  readonly ci_incomplete_or_unknown_prs: number;
  readonly obligations_total: number;
  readonly obligations_resolved: number;
  readonly obligations_unresolved: number;
  readonly prs_with_unresolved_obligations: number;
  readonly behavioral_bundles_total: number;
  readonly ci_verified_bundles_total: number;
  readonly prs_with_unknowns: number;
  readonly prs_with_attention: number;
}

export interface AuditWindowManifestBody {
  readonly schema: typeof AUDIT_WINDOW_MANIFEST_SCHEMA;
  readonly exported_at: string;
  readonly predicate_type: typeof AUDIT_WINDOW_PREDICATE_TYPE;
  readonly tenant_id: string;
  readonly scope: AuditWindowScope;
  readonly pr_count: number;
  readonly prs: readonly {
    readonly change: {
      readonly host: string;
      readonly owner: string;
      readonly repo: string;
      readonly number: number;
    };
    readonly path: string;
    readonly state: 'open' | 'merged';
    readonly window_timestamp: string;
    readonly head_sha: string | null;
    readonly landed_sha: string | null;
    readonly ledger_head: {
      readonly seq: number;
      readonly hash: string;
    };
    readonly pack_manifest_sha256: string;
  }[];
  readonly files: readonly AuditWindowFileDigest[];
}

export interface AuditWindowManifest extends AuditWindowManifestBody {
  readonly integrity: {
    readonly manifest_sha256: string;
  };
}

export interface AuditWindowSummary {
  readonly schema: typeof AUDIT_WINDOW_SUMMARY_SCHEMA;
  readonly generated_at: string;
  readonly tenant_id: string;
  readonly scope: AuditWindowScope;
  readonly rollup: AuditWindowRollup;
  readonly prs: readonly AuditWindowPrSummary[];
}

/**
 * Zero-PII, zero-secret multi-PR / release-window in-toto custom predicate ready for
 * `actions/attest@v4` (`predicate-type: https://fieldstation.sh/attestations/audit-window/v1`).
 */
export interface AuditWindowPredicate {
  readonly schema: typeof AUDIT_WINDOW_PREDICATE_TYPE;
  readonly generated_at: string;
  readonly tenant_id: string;
  readonly scope: AuditWindowScope;
  readonly rollup: AuditWindowRollup;
  readonly prs: readonly AuditWindowPrSummary[];
}

const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const SHA_40_RE = /^[0-9a-f]{40}$/;
const SHA_64_RE = /^[0-9a-f]{64}$/;
const TENANT_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const REPO_SPEC_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const REL_FILE_PATH_RE = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;

const LANDED_RELATIONS: readonly LandedRelation[] = [
  'same-commit',
  'patch-equivalent-established',
  'differs-established',
  'unknown',
];

const SCOPE_KEYS = ['repo', 'state', 'since', 'until'] as const;
const CHANGE_KEYS = ['host', 'owner', 'repo', 'number'] as const;
const LEDGER_HEAD_KEYS = ['seq', 'hash'] as const;
const FILE_DIGEST_KEYS = ['path', 'sha256', 'bytes'] as const;
const MANIFEST_PR_KEYS = [
  'change',
  'path',
  'state',
  'window_timestamp',
  'head_sha',
  'landed_sha',
  'ledger_head',
  'pack_manifest_sha256',
] as const;
const MANIFEST_BODY_KEYS = [
  'schema',
  'exported_at',
  'predicate_type',
  'tenant_id',
  'scope',
  'pr_count',
  'prs',
  'files',
] as const;
const MANIFEST_KEYS = [...MANIFEST_BODY_KEYS, 'integrity'] as const;
const SUMMARY_KEYS = ['schema', 'generated_at', 'tenant_id', 'scope', 'rollup', 'prs'] as const;
const PR_SUMMARY_KEYS = [
  'change',
  'path',
  'state',
  'window_timestamp',
  'head_sha',
  'landed_sha',
  'landed_relation',
  'ledger_head',
  'pack_manifest_sha256',
  'independent_human_approval',
  'ci_gates',
  'obligations',
  'behavioral_verification',
  'not_known_count',
  'attention_count',
] as const;
const ROLLUP_KEYS = [
  'total_prs',
  'merged_prs',
  'open_prs',
  'independent_human_approved_prs',
  'non_independent_or_unapproved_prs',
  'unknown_approval_prs',
  'landed_verified_prs',
  'landed_differs_prs',
  'landed_unknown_prs',
  'ci_all_passed_prs',
  'ci_with_failures_prs',
  'ci_incomplete_or_unknown_prs',
  'obligations_total',
  'obligations_resolved',
  'obligations_unresolved',
  'prs_with_unresolved_obligations',
  'behavioral_bundles_total',
  'ci_verified_bundles_total',
  'prs_with_unknowns',
  'prs_with_attention',
] as const;

function hasExactKeys(obj: Record<string, unknown>, allowed: readonly string[]): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== allowed.length) return false;
  return allowed.every((k) => Object.prototype.hasOwnProperty.call(obj, k));
}

function isNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0;
}

function cmpAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function compareChangeIds(a: ChangeId, b: ChangeId): number {
  return (
    cmpAscii(a.host, b.host) ||
    cmpAscii(a.owner, b.owner) ||
    cmpAscii(a.repo, b.repo) ||
    a.number - b.number
  );
}

/** Deterministic POSIX relative directory path for a PR pack inside a multi-PR audit window. */
export function auditWindowPrRelDir(change: ChangeId): string {
  return `prs/${change.host}/${change.owner}/${change.repo}/${change.number}`;
}

/**
 * Normalizes a `--since` or `--until` date/timestamp filter into a canonical UTC ISO-8601
 * string (`YYYY-MM-DDTHH:MM:SSZ`), or returns `null` when invalid.
 * Calendar dates (`YYYY-MM-DD`) expand to start-of-day (`00:00:00Z`) for `since` and
 * end-of-day (`23:59:59Z`) for `until`.
 */
export function normalizeWindowBound(raw: string, bound: 'since' | 'until'): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  const dateOnly = DATE_ONLY_RE.exec(trimmed);
  if (dateOnly !== null) {
    const candidate =
      bound === 'since'
        ? `${dateOnly[1]}-${dateOnly[2]}-${dateOnly[3]}T00:00:00Z`
        : `${dateOnly[1]}-${dateOnly[2]}-${dateOnly[3]}T23:59:59Z`;
    return utcSeconds(candidate) === null ? null : candidate;
  }
  return utcSeconds(trimmed) === null ? null : trimmed;
}

export function timestampWithinWindow(
  timestamp: string,
  since: string | null,
  until: string | null,
): boolean {
  const ts = utcSeconds(timestamp);
  if (ts === null) return false;
  if (since !== null) {
    const s = utcSeconds(since);
    if (s === null || ts < s) return false;
  }
  if (until !== null) {
    const u = utcSeconds(until);
    if (u === null || ts > u) return false;
  }
  return true;
}

export function buildAuditWindowPrSummary(input: {
  readonly manifest: AuditPackManifest;
  readonly predicate: AuditPackPredicate;
  readonly windowTimestamp: string;
}): AuditWindowPrSummary {
  const { manifest, predicate, windowTimestamp } = input;
  if (utcSeconds(windowTimestamp) === null) {
    throw new Error(`windowTimestamp must be a valid UTC ISO-8601 timestamp (got ${JSON.stringify(windowTimestamp)})`);
  }
  return {
    change: {
      host: predicate.change.host,
      owner: predicate.change.owner,
      repo: predicate.change.repo,
      number: predicate.change.number,
    },
    path: auditWindowPrRelDir(predicate.change),
    state: predicate.state,
    window_timestamp: windowTimestamp,
    head_sha: predicate.revision.head_sha,
    landed_sha: predicate.revision.landed?.sha ?? null,
    landed_relation: predicate.revision.landed?.relation ?? null,
    ledger_head: {
      seq: predicate.ledger.head_seq,
      hash: predicate.ledger.head_hash,
    },
    pack_manifest_sha256: manifest.integrity.manifest_sha256,
    independent_human_approval: predicate.segregation_of_duties.independent_human_approval,
    ci_gates: {
      status: predicate.ci_gates.status,
      total: predicate.ci_gates.total,
      passed: predicate.ci_gates.passed,
      failed: predicate.ci_gates.failed,
      pending: predicate.ci_gates.pending,
      other: predicate.ci_gates.other,
    },
    obligations: {
      status: predicate.obligations.status,
      total: predicate.obligations.total,
      resolved: predicate.obligations.resolved,
      unresolved: predicate.obligations.unresolved,
    },
    behavioral_verification: {
      bundles_recorded: predicate.behavioral_verification.bundles_recorded,
      ci_verified_bundles: predicate.behavioral_verification.ci_verified_bundles,
      local_claimed_bundles: predicate.behavioral_verification.local_claimed_bundles,
    },
    not_known_count: predicate.not_known_count,
    attention_count: predicate.attention_ids.length,
  };
}

export function computeAuditWindowRollup(prs: readonly AuditWindowPrSummary[]): AuditWindowRollup {
  let merged = 0;
  let open = 0;
  let approvedYes = 0;
  let approvedNo = 0;
  let approvedUnknown = 0;
  let landedVerified = 0;
  let landedDiffers = 0;
  let landedUnknown = 0;
  let ciAllPassed = 0;
  let ciWithFailures = 0;
  let ciIncompleteOrUnknown = 0;
  let obTotal = 0;
  let obResolved = 0;
  let obUnresolved = 0;
  let prsWithUnresolvedOb = 0;
  let bundlesTotal = 0;
  let ciVerifiedBundlesTotal = 0;
  let prsWithUnknowns = 0;
  let prsWithAttention = 0;

  for (const pr of prs) {
    if (pr.state === 'merged') {
      merged++;
      if (pr.landed_relation === 'same-commit' || pr.landed_relation === 'patch-equivalent-established') {
        landedVerified++;
      } else if (pr.landed_relation === 'differs-established') {
        landedDiffers++;
      } else {
        landedUnknown++;
      }
    } else {
      open++;
    }

    if (pr.independent_human_approval === 'yes') approvedYes++;
    else if (pr.independent_human_approval === 'no') approvedNo++;
    else approvedUnknown++;

    if (pr.ci_gates.failed > 0) {
      ciWithFailures++;
    } else if (
      pr.ci_gates.status === 'stated' &&
      pr.ci_gates.total > 0 &&
      pr.ci_gates.passed === pr.ci_gates.total &&
      pr.ci_gates.pending === 0 &&
      pr.ci_gates.other === 0
    ) {
      ciAllPassed++;
    } else {
      ciIncompleteOrUnknown++;
    }

    obTotal += pr.obligations.total;
    obResolved += pr.obligations.resolved;
    obUnresolved += pr.obligations.unresolved;
    if (pr.obligations.unresolved > 0 || pr.obligations.status === 'unknown') {
      prsWithUnresolvedOb++;
    }

    bundlesTotal += pr.behavioral_verification.bundles_recorded;
    ciVerifiedBundlesTotal += pr.behavioral_verification.ci_verified_bundles;

    if (pr.not_known_count > 0) prsWithUnknowns++;
    if (pr.attention_count > 0) prsWithAttention++;
  }

  return {
    total_prs: prs.length,
    merged_prs: merged,
    open_prs: open,
    independent_human_approved_prs: approvedYes,
    non_independent_or_unapproved_prs: approvedNo,
    unknown_approval_prs: approvedUnknown,
    landed_verified_prs: landedVerified,
    landed_differs_prs: landedDiffers,
    landed_unknown_prs: landedUnknown,
    ci_all_passed_prs: ciAllPassed,
    ci_with_failures_prs: ciWithFailures,
    ci_incomplete_or_unknown_prs: ciIncompleteOrUnknown,
    obligations_total: obTotal,
    obligations_resolved: obResolved,
    obligations_unresolved: obUnresolved,
    prs_with_unresolved_obligations: prsWithUnresolvedOb,
    behavioral_bundles_total: bundlesTotal,
    ci_verified_bundles_total: ciVerifiedBundlesTotal,
    prs_with_unknowns: prsWithUnknowns,
    prs_with_attention: prsWithAttention,
  };
}

export function buildAuditWindowSummary(input: {
  readonly generatedAt: string;
  readonly tenantId: string;
  readonly scope: AuditWindowScope;
  readonly prs: readonly AuditWindowPrSummary[];
}): AuditWindowSummary {
  const sorted = [...input.prs].sort((a, b) => compareChangeIds(a.change, b.change));
  return {
    schema: AUDIT_WINDOW_SUMMARY_SCHEMA,
    generated_at: input.generatedAt,
    tenant_id: input.tenantId,
    scope: {
      repo: input.scope.repo,
      state: input.scope.state,
      since: input.scope.since,
      until: input.scope.until,
    },
    rollup: computeAuditWindowRollup(sorted),
    prs: sorted,
  };
}

export function buildAuditWindowPredicate(input: {
  readonly generatedAt: string;
  readonly tenantId: string;
  readonly scope: AuditWindowScope;
  readonly prs: readonly AuditWindowPrSummary[];
}): AuditWindowPredicate {
  const sorted = [...input.prs].sort((a, b) => compareChangeIds(a.change, b.change));
  return {
    schema: AUDIT_WINDOW_PREDICATE_TYPE,
    generated_at: input.generatedAt,
    tenant_id: input.tenantId,
    scope: {
      repo: input.scope.repo,
      state: input.scope.state,
      since: input.scope.since,
      until: input.scope.until,
    },
    rollup: computeAuditWindowRollup(sorted),
    prs: sorted,
  };
}

export function renderAuditWindowSummaryMarkdown(summary: AuditWindowSummary): string {
  const r = summary.rollup;
  const scopeParts: string[] = [
    `repo: \`${summary.scope.repo ?? 'all'}\``,
    `state: \`${summary.scope.state}\``,
  ];
  if (summary.scope.since !== null) scopeParts.push(`since: \`${summary.scope.since}\``);
  if (summary.scope.until !== null) scopeParts.push(`until: \`${summary.scope.until}\``);

  const lines: string[] = [
    `# SOC 2 CC8.1 Audit Window Summary`,
    ``,
    `- **Tenant:** \`${summary.tenant_id}\``,
    `- **Generated:** \`${summary.generated_at}\``,
    `- **Scope:** ${scopeParts.join(' · ')}`,
    `- **PRs exported:** ${r.total_prs} (${r.merged_prs} merged, ${r.open_prs} open)`,
    `- **Independent human approval:** ${r.independent_human_approved_prs} yes · ${r.non_independent_or_unapproved_prs} no · ${r.unknown_approval_prs} unknown`,
    `- **Landed commit reconciliation (merged):** ${r.landed_verified_prs} verified · ${r.landed_differs_prs} differs · ${r.landed_unknown_prs} unknown`,
    `- **CI gates:** ${r.ci_all_passed_prs} all passed · ${r.ci_with_failures_prs} with failures · ${r.ci_incomplete_or_unknown_prs} incomplete/unknown`,
    `- **Obligations:** ${r.obligations_resolved}/${r.obligations_total} resolved (${r.obligations_unresolved} unresolved across ${r.prs_with_unresolved_obligations} PRs)`,
    `- **Behavioral verification bundles:** ${r.behavioral_bundles_total} total (${r.ci_verified_bundles_total} CI-verified)`,
    `- **PRs with unknowns / attention:** ${r.prs_with_unknowns} with unknowns · ${r.prs_with_attention} with attention items`,
    ``,
    `## Pull Requests`,
    ``,
    `| PR | State | Timestamp | Head | Landed | Indep. Human Approval | CI | Obligations | Pack SHA-256 |`,
    `| --- | --- | --- | --- | --- | --- | --- | --- | --- |`,
  ];

  for (const pr of summary.prs) {
    const ref = `\`${pr.change.owner}/${pr.change.repo}#${pr.change.number}\``;
    const head = pr.head_sha !== null ? `\`${pr.head_sha.slice(0, 7)}\`` : 'unknown';
    const landed =
      pr.state === 'open'
        ? '-'
        : pr.landed_sha !== null
          ? `\`${pr.landed_sha.slice(0, 7)}\` (${pr.landed_relation ?? 'unknown'})`
          : 'unknown';
    const ci =
      pr.ci_gates.status === 'unknown'
        ? 'unknown'
        : `${pr.ci_gates.passed}/${pr.ci_gates.total} passed${pr.ci_gates.failed > 0 ? `, ${pr.ci_gates.failed} failed` : ''}`;
    const ob =
      pr.obligations.status === 'unknown'
        ? 'unknown'
        : `${pr.obligations.resolved}/${pr.obligations.total}`;
    const packSha = `\`${pr.pack_manifest_sha256.slice(0, 12)}\``;
    lines.push(
      `| ${ref} | ${pr.state} | \`${pr.window_timestamp}\` | ${head} | ${landed} | ${pr.independent_human_approval} | ${ci} | ${ob} | ${packSha} |`,
    );
  }

  return `${lines.join('\n')}\n`;
}

export function sealAuditWindowManifest(
  body: AuditWindowManifestBody,
  sha256Hex: (text: string) => string,
): AuditWindowManifest {
  const manifestSha256 = sha256Hex(canonicalize(body));
  return {
    ...body,
    integrity: {
      manifest_sha256: manifestSha256,
    },
  };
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

function isValidScopeObj(raw: unknown): boolean {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return false;
  const s = raw as Record<string, unknown>;
  if (!hasExactKeys(s, SCOPE_KEYS)) return false;
  if (s.repo !== null && (typeof s.repo !== 'string' || !REPO_SPEC_RE.test(s.repo))) return false;
  if (s.state !== 'all' && s.state !== 'open' && s.state !== 'merged') return false;
  if (s.since !== null && (typeof s.since !== 'string' || utcSeconds(s.since) === null)) return false;
  if (s.until !== null && (typeof s.until !== 'string' || utcSeconds(s.until) === null)) return false;
  if (typeof s.since === 'string' && typeof s.until === 'string') {
    const ss = utcSeconds(s.since);
    const uu = utcSeconds(s.until);
    if (ss === null || uu === null || ss > uu) return false;
  }
  return true;
}

function isValidFilePath(raw: unknown): raw is string {
  if (typeof raw !== 'string' || !REL_FILE_PATH_RE.test(raw)) return false;
  return !raw.split('/').some((seg) => seg === '.' || seg === '..');
}

export function validateAuditWindowManifest(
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
  if (o.schema !== AUDIT_WINDOW_MANIFEST_SCHEMA) {
    problems.push(`manifest.schema: expected ${AUDIT_WINDOW_MANIFEST_SCHEMA}`);
  }
  if (typeof o.exported_at !== 'string' || utcSeconds(o.exported_at) === null) {
    problems.push('manifest.exported_at: expected UTC ISO-8601 timestamp');
  }
  if (o.predicate_type !== AUDIT_WINDOW_PREDICATE_TYPE) {
    problems.push(`manifest.predicate_type: expected ${AUDIT_WINDOW_PREDICATE_TYPE}`);
  }
  if (typeof o.tenant_id !== 'string' || !TENANT_ID_RE.test(o.tenant_id)) {
    problems.push('manifest.tenant_id: invalid tenant identifier');
  }
  if (!isValidScopeObj(o.scope)) {
    problems.push('manifest.scope: malformed scope object');
  }
  if (typeof o.pr_count !== 'number' || !Number.isInteger(o.pr_count) || o.pr_count < 1) {
    problems.push('manifest.pr_count: expected positive integer');
  }

  if (!Array.isArray(o.prs)) {
    problems.push('manifest.prs: expected array');
  } else {
    if (typeof o.pr_count === 'number' && o.prs.length !== o.pr_count) {
      problems.push(`manifest.prs: length (${o.prs.length}) does not match pr_count (${o.pr_count})`);
    }
    const seenPaths = new Set<string>();
    for (let i = 0; i < o.prs.length; i++) {
      const entry = o.prs[i] as Record<string, unknown> | null;
      if (typeof entry !== 'object' || entry === null || Array.isArray(entry) || !hasExactKeys(entry, MANIFEST_PR_KEYS)) {
        problems.push(`manifest.prs[${i}]: malformed PR entry`);
        continue;
      }
      if (!isValidChangeObj(entry.change)) {
        problems.push(`manifest.prs[${i}].change: malformed change identifier`);
        continue;
      }
      const ch = entry.change as ChangeId;
      const expectedPath = auditWindowPrRelDir(ch);
      if (entry.path !== expectedPath) {
        problems.push(`manifest.prs[${i}].path: expected ${expectedPath}`);
      } else if (seenPaths.has(expectedPath)) {
        problems.push(`manifest.prs[${i}]: duplicate PR entry ${expectedPath}`);
      } else {
        seenPaths.add(expectedPath);
      }
      if (entry.state !== 'open' && entry.state !== 'merged') {
        problems.push(`manifest.prs[${i}].state: expected "open" or "merged"`);
      }
      if (typeof entry.window_timestamp !== 'string' || utcSeconds(entry.window_timestamp) === null) {
        problems.push(`manifest.prs[${i}].window_timestamp: expected UTC ISO-8601 timestamp`);
      }
      if (entry.head_sha !== null && (typeof entry.head_sha !== 'string' || !SHA_40_RE.test(entry.head_sha))) {
        problems.push(`manifest.prs[${i}].head_sha: expected null or 40-char hex SHA`);
      }
      if (entry.landed_sha !== null && (typeof entry.landed_sha !== 'string' || !SHA_40_RE.test(entry.landed_sha))) {
        problems.push(`manifest.prs[${i}].landed_sha: expected null or 40-char hex SHA`);
      }
      if (entry.state === 'open' && entry.landed_sha !== null) {
        problems.push(`manifest.prs[${i}].landed_sha: must be null when state is "open"`);
      }
      const lh = entry.ledger_head as Record<string, unknown> | null;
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
        problems.push(`manifest.prs[${i}].ledger_head: malformed ledger head`);
      }
      if (typeof entry.pack_manifest_sha256 !== 'string' || !SHA_64_RE.test(entry.pack_manifest_sha256)) {
        problems.push(`manifest.prs[${i}].pack_manifest_sha256: expected 64-char hex SHA-256`);
      }
    }
  }

  if (!Array.isArray(o.files) || o.files.length === 0) {
    problems.push('manifest.files: expected non-empty array');
  } else {
    const seenFiles = new Set<string>();
    for (let i = 0; i < o.files.length; i++) {
      const f = o.files[i] as Record<string, unknown> | null;
      if (
        typeof f !== 'object' ||
        f === null ||
        Array.isArray(f) ||
        !hasExactKeys(f, FILE_DIGEST_KEYS) ||
        !isValidFilePath(f.path) ||
        typeof f.sha256 !== 'string' ||
        !SHA_64_RE.test(f.sha256) ||
        !isNonNegInt(f.bytes)
      ) {
        problems.push(`manifest.files[${i}]: malformed file digest`);
        continue;
      }
      if (seenFiles.has(f.path)) {
        problems.push(`manifest.files[${i}]: duplicate path ${f.path}`);
      } else {
        seenFiles.add(f.path);
      }
    }
    for (const requiredTop of AUDIT_WINDOW_TOP_FILES) {
      if (!seenFiles.has(requiredTop)) {
        problems.push(`manifest.files: missing required top-level file ${requiredTop}`);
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
    problems.push('manifest.integrity: expected { manifest_sha256: <64-hex> }');
  } else if (problems.length === 0) {
    const body: AuditWindowManifestBody = {
      schema: o.schema as typeof AUDIT_WINDOW_MANIFEST_SCHEMA,
      exported_at: o.exported_at as string,
      predicate_type: o.predicate_type as typeof AUDIT_WINDOW_PREDICATE_TYPE,
      tenant_id: o.tenant_id as string,
      scope: o.scope as AuditWindowScope,
      pr_count: o.pr_count as number,
      prs: o.prs as AuditWindowManifestBody['prs'],
      files: o.files as AuditWindowManifestBody['files'],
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

function validatePrSummaryArray(raw: unknown, prefix: string): string[] {
  const problems: string[] = [];
  if (!Array.isArray(raw) || raw.length === 0) {
    return [`${prefix}: expected non-empty array`];
  }
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i] as Record<string, unknown> | null;
    if (typeof item !== 'object' || item === null || Array.isArray(item) || !hasExactKeys(item, PR_SUMMARY_KEYS)) {
      problems.push(`${prefix}[${i}]: malformed PR summary`);
      continue;
    }
    if (!isValidChangeObj(item.change)) {
      problems.push(`${prefix}[${i}].change: malformed change identifier`);
      continue;
    }
    const expectedPath = auditWindowPrRelDir(item.change as ChangeId);
    if (item.path !== expectedPath) {
      problems.push(`${prefix}[${i}].path: expected ${expectedPath}`);
    }
    if (item.state !== 'open' && item.state !== 'merged') {
      problems.push(`${prefix}[${i}].state: expected "open" or "merged"`);
    }
    if (typeof item.window_timestamp !== 'string' || utcSeconds(item.window_timestamp) === null) {
      problems.push(`${prefix}[${i}].window_timestamp: expected UTC ISO-8601 timestamp`);
    }
    if (item.head_sha !== null && (typeof item.head_sha !== 'string' || !SHA_40_RE.test(item.head_sha))) {
      problems.push(`${prefix}[${i}].head_sha: expected null or 40-char hex SHA`);
    }
    if (item.landed_sha !== null && (typeof item.landed_sha !== 'string' || !SHA_40_RE.test(item.landed_sha))) {
      problems.push(`${prefix}[${i}].landed_sha: expected null or 40-char hex SHA`);
    }
    if (
      item.landed_relation !== null &&
      !(LANDED_RELATIONS as readonly unknown[]).includes(item.landed_relation)
    ) {
      problems.push(`${prefix}[${i}].landed_relation: invalid landed relation`);
    }
    const lh = item.ledger_head as Record<string, unknown> | null;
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
      problems.push(`${prefix}[${i}].ledger_head: malformed ledger head`);
    }
    if (typeof item.pack_manifest_sha256 !== 'string' || !SHA_64_RE.test(item.pack_manifest_sha256)) {
      problems.push(`${prefix}[${i}].pack_manifest_sha256: expected 64-char hex SHA-256`);
    }
    if (
      item.independent_human_approval !== 'yes' &&
      item.independent_human_approval !== 'no' &&
      item.independent_human_approval !== 'unknown'
    ) {
      problems.push(`${prefix}[${i}].independent_human_approval: invalid value`);
    }
    const ci = item.ci_gates as Record<string, unknown> | null;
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
      problems.push(`${prefix}[${i}].ci_gates: malformed CI summary`);
    }
    const obs = item.obligations as Record<string, unknown> | null;
    if (
      typeof obs !== 'object' ||
      obs === null ||
      Array.isArray(obs) ||
      !hasExactKeys(obs, ['status', 'total', 'resolved', 'unresolved']) ||
      (obs.status !== 'stated' && obs.status !== 'none' && obs.status !== 'unknown') ||
      !isNonNegInt(obs.total) ||
      !isNonNegInt(obs.resolved) ||
      !isNonNegInt(obs.unresolved) ||
      obs.total !== obs.resolved + obs.unresolved
    ) {
      problems.push(`${prefix}[${i}].obligations: malformed obligations summary`);
    }
    const bv = item.behavioral_verification as Record<string, unknown> | null;
    if (
      typeof bv !== 'object' ||
      bv === null ||
      Array.isArray(bv) ||
      !hasExactKeys(bv, ['bundles_recorded', 'ci_verified_bundles', 'local_claimed_bundles']) ||
      !isNonNegInt(bv.bundles_recorded) ||
      !isNonNegInt(bv.ci_verified_bundles) ||
      !isNonNegInt(bv.local_claimed_bundles) ||
      bv.bundles_recorded !== bv.ci_verified_bundles + bv.local_claimed_bundles
    ) {
      problems.push(`${prefix}[${i}].behavioral_verification: malformed behavioral summary`);
    }
    if (!isNonNegInt(item.not_known_count) || !isNonNegInt(item.attention_count)) {
      problems.push(`${prefix}[${i}]: invalid unknown/attention counts`);
    }
  }
  return problems;
}

function validateWindowDoc(
  raw: unknown,
  expectedSchema: typeof AUDIT_WINDOW_PREDICATE_TYPE | typeof AUDIT_WINDOW_SUMMARY_SCHEMA,
  label: string,
): string[] {
  const problems: string[] = [];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return [`${label}: expected a JSON object`];
  }
  const o = raw as Record<string, unknown>;
  if (!hasExactKeys(o, SUMMARY_KEYS)) {
    return [`${label}: unexpected or missing top-level fields`];
  }
  if (o.schema !== expectedSchema) {
    problems.push(`${label}.schema: expected ${expectedSchema}`);
  }
  if (typeof o.generated_at !== 'string' || utcSeconds(o.generated_at) === null) {
    problems.push(`${label}.generated_at: expected UTC ISO-8601 timestamp`);
  }
  if (typeof o.tenant_id !== 'string' || !TENANT_ID_RE.test(o.tenant_id)) {
    problems.push(`${label}.tenant_id: invalid tenant identifier`);
  }
  if (!isValidScopeObj(o.scope)) {
    problems.push(`${label}.scope: malformed scope object`);
  }
  const rollup = o.rollup as Record<string, unknown> | null;
  if (
    typeof rollup !== 'object' ||
    rollup === null ||
    Array.isArray(rollup) ||
    !hasExactKeys(rollup, ROLLUP_KEYS) ||
    !ROLLUP_KEYS.every((k) => isNonNegInt(rollup[k]))
  ) {
    problems.push(`${label}.rollup: malformed rollup counts`);
  }
  problems.push(...validatePrSummaryArray(o.prs, `${label}.prs`));
  return problems;
}

export function validateAuditWindowPredicate(raw: unknown): string[] {
  return validateWindowDoc(raw, AUDIT_WINDOW_PREDICATE_TYPE, 'predicate');
}

export function validateAuditWindowSummary(raw: unknown): string[] {
  return validateWindowDoc(raw, AUDIT_WINDOW_SUMMARY_SCHEMA, 'summary');
}
