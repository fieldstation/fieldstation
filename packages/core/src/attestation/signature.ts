// Pure ES2024 canonical payload builders, detached SSH signature envelopes, and
// boundary-verified attestation metadata for Fieldstation (`fst`).
//
// Zero `node:*`, crypto, or clock imports: actual `ssh-keygen -Y sign` and
// `ssh-keygen -Y verify` execution happens strictly at the boundary in
// `@fieldstationsh/github`. Core validates and ingests only non-PII structured
// verification metadata (`OperatorAttestation`).

import type { ChangeId, RunBy } from '../input/collected.ts';
import type { VerificationEvidenceBundle } from '../evidence/bundle.ts';
import { canonicalize } from '../ledger/jcs.ts';
import { utcSeconds } from '../time/utc.ts';

export const SSH_JUDGMENT_NAMESPACE = 'fieldstation-judgment/1' as const;
export const SSH_EVIDENCE_NAMESPACE = 'fieldstation-evidence/1' as const;
export const SSH_AUDIT_PACK_NAMESPACE = 'fieldstation-audit-pack/1' as const;
export const SSH_AUDIT_WINDOW_NAMESPACE = 'fieldstation-audit-window/1' as const;
export const DETACHED_SSH_SIGNATURE_SCHEMA = 'fieldstation-ssh-sig/1' as const;
export const SSH_ATTESTATION_SCHEME = 'ssh-keygen-v1' as const;

export const ATTESTATION_NAMESPACES = [
  SSH_JUDGMENT_NAMESPACE,
  SSH_EVIDENCE_NAMESPACE,
  SSH_AUDIT_PACK_NAMESPACE,
  SSH_AUDIT_WINDOW_NAMESPACE,
] as const;
export type AttestationNamespace = (typeof ATTESTATION_NAMESPACES)[number];

export const ATTESTATION_STATUSES = ['verified', 'unverified', 'invalid'] as const;
export type AttestationStatus = (typeof ATTESTATION_STATUSES)[number];

export const ATTESTATION_VERIFIERS = ['local', 'ci'] as const;
export type AttestationVerifier = (typeof ATTESTATION_VERIFIERS)[number];

/** Standard OpenSSH SHA-256 public key fingerprint (`SHA256:` + 43 base64 chars, no padding). */
export const SSH_KEY_FINGERPRINT_RE = /^SHA256:[A-Za-z0-9+/]{43}$/;
/** Non-PII governed signer identity label (explicitly excludes emails / `@`-mentions / whitespace). */
export const ATTESTATION_PRINCIPAL_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const SHA_40_RE = /^[0-9a-f]{40}$/;
const SHA_64_RE = /^[0-9a-f]{64}$/;

/**
 * Canonical JCS payload signed with `ssh-keygen -Y sign -n fieldstation-judgment/1`
 * for `fst judge` and `fst accept-risk`. Free-text `scope` and `reason` are hashed
 * so detached signature files never carry free-text PII while binding exact text.
 */
export interface JudgmentSignaturePayload {
  readonly schema: typeof SSH_JUDGMENT_NAMESPACE;
  readonly kind: 'sufficiency' | 'risk-accepted';
  readonly change: {
    readonly host: string;
    readonly owner: string;
    readonly repo: string;
    readonly number: number;
  };
  readonly head_sha: string;
  readonly item_id: string;
  readonly obligation_id: string;
  readonly actor_id: string;
  readonly run_by: RunBy;
  readonly value: 'human-confirmed-in-scope' | 'needs-review' | 'insufficient' | null;
  readonly covers_whole_criterion: boolean | null;
  readonly scope_sha256: string;
  readonly reason_sha256: string;
  readonly evidence_ids: readonly string[];
  readonly bundle_sha256: string | null;
  readonly signed_at: string;
}

/**
 * Canonical JCS payload signed with `ssh-keygen -Y sign -n fieldstation-evidence/1`
 * for triaged `fieldstation-evidence/1` bundles (`fst triage --sign`).
 */
export interface EvidenceSignaturePayload {
  readonly schema: typeof SSH_EVIDENCE_NAMESPACE;
  readonly change: {
    readonly host: string;
    readonly repo: string;
    readonly pr: number;
  };
  readonly head_sha: string;
  readonly checked_sha: string;
  readonly run_id: string;
  readonly bundle_sha256: string;
  readonly signed_by_actor: string;
  readonly signed_at: string;
}

/**
 * Canonical JCS payload signed with `ssh-keygen -Y sign -n fieldstation-audit-pack/1`
 * for exported SOC 2 CC8.1 audit packs (`fst export --sign`).
 */
export interface AuditPackSignaturePayload {
  readonly schema: typeof SSH_AUDIT_PACK_NAMESPACE;
  readonly change: {
    readonly host: string;
    readonly owner: string;
    readonly repo: string;
    readonly number: number;
  };
  readonly head_sha: string;
  readonly landed_sha: string | null;
  readonly ledger_head_seq: number;
  readonly ledger_head_hash: string;
  readonly manifest_sha256: string;
  readonly predicate_sha256: string;
  readonly signed_at: string;
}

/**
 * Canonical JCS payload signed with `ssh-keygen -Y sign -n fieldstation-audit-window/1`
 * for exported multi-PR / release-window SOC 2 CC8.1 audit packs (`fst export --all --sign`).
 */
export interface AuditWindowSignaturePayload {
  readonly schema: typeof SSH_AUDIT_WINDOW_NAMESPACE;
  readonly tenant_id: string;
  readonly scope: {
    readonly repo: string | null;
    readonly state: 'all' | 'open' | 'merged';
    readonly since: string | null;
    readonly until: string | null;
  };
  readonly pr_count: number;
  readonly manifest_sha256: string;
  readonly predicate_sha256: string;
  readonly signed_at: string;
}

export type SignablePayload =
  | JudgmentSignaturePayload
  | EvidenceSignaturePayload
  | AuditPackSignaturePayload
  | AuditWindowSignaturePayload;

/** Detached SSH signature envelope persisted alongside bundles (`bundle.sig.json`) or under `<tenant>/attestations/`. */
export interface DetachedSshSignature {
  readonly schema: typeof DETACHED_SSH_SIGNATURE_SCHEMA;
  readonly namespace: AttestationNamespace;
  readonly payload: SignablePayload;
  readonly payload_sha256: string;
  readonly key_fingerprint: string;
  readonly ssh_signature: string;
}

/**
 * Boundary-verified cryptographic attestation metadata persisted in ledger entries.
 * Zero raw signatures, zero keys, zero emails/PII.
 */
export interface OperatorAttestation {
  readonly scheme: typeof SSH_ATTESTATION_SCHEME;
  readonly namespace: AttestationNamespace;
  readonly status: AttestationStatus;
  readonly verifiedBy: AttestationVerifier;
  readonly keyFingerprint: string;
  readonly principal: string | null;
  readonly payloadSha256: string;
  readonly headSha: string;
}

export function canonicalSignaturePayload(payload: SignablePayload): string {
  return canonicalize(payload);
}

export function buildJudgmentSignaturePayload(
  input: {
    readonly kind: 'sufficiency' | 'risk-accepted';
    readonly change: ChangeId;
    readonly headSha: string;
    readonly itemId: string;
    readonly obligationId: string;
    readonly actorId: string;
    readonly runBy: RunBy;
    readonly value: 'human-confirmed-in-scope' | 'needs-review' | 'insufficient' | null;
    readonly coversWholeCriterion: boolean | null;
    readonly scope: string;
    readonly reason: string;
    readonly evidenceIds?: readonly string[];
    readonly bundleSha256?: string | null;
    readonly signedAt: string;
  },
  sha256Hex: (text: string) => string,
): JudgmentSignaturePayload {
  if (!SHA_40_RE.test(input.headSha)) {
    throw new Error(`Judgment signing requires a full 40-char head SHA (got ${JSON.stringify(input.headSha)})`);
  }
  if (input.bundleSha256 !== undefined && input.bundleSha256 !== null && !SHA_64_RE.test(input.bundleSha256)) {
    throw new Error('bundleSha256 must be a 64-char lowercase hex SHA-256 digest');
  }
  if (utcSeconds(input.signedAt) === null) {
    throw new Error(`signedAt must be a UTC ISO-8601 timestamp (got ${JSON.stringify(input.signedAt)})`);
  }
  return {
    schema: SSH_JUDGMENT_NAMESPACE,
    kind: input.kind,
    change: {
      host: input.change.host,
      owner: input.change.owner,
      repo: input.change.repo,
      number: input.change.number,
    },
    head_sha: input.headSha,
    item_id: input.itemId,
    obligation_id: input.obligationId,
    actor_id: input.actorId,
    run_by: input.runBy,
    value: input.value,
    covers_whole_criterion: input.coversWholeCriterion,
    scope_sha256: sha256Hex(input.scope),
    reason_sha256: sha256Hex(input.reason),
    evidence_ids: [...(input.evidenceIds ?? [])].sort(),
    bundle_sha256: input.bundleSha256 ?? null,
    signed_at: input.signedAt,
  };
}

export function buildEvidenceSignaturePayload(
  bundle: VerificationEvidenceBundle,
  signedByActor: string,
  signedAt: string,
): EvidenceSignaturePayload {
  if (bundle.change.head_sha === null || !SHA_40_RE.test(bundle.change.head_sha)) {
    throw new Error('Cannot sign an evidence bundle without a 40-char change.head_sha');
  }
  if (bundle.change.checked_sha === null || !SHA_40_RE.test(bundle.change.checked_sha)) {
    throw new Error('Cannot sign an evidence bundle without a 40-char change.checked_sha');
  }
  if (!SHA_64_RE.test(bundle.integrity.bundle_sha256)) {
    throw new Error('Cannot sign an evidence bundle without a valid 64-char bundle_sha256');
  }
  if (!ATTESTATION_PRINCIPAL_RE.test(signedByActor)) {
    throw new Error('signedByActor must be a non-PII actor identifier');
  }
  if (utcSeconds(signedAt) === null) {
    throw new Error(`signedAt must be a UTC ISO-8601 timestamp (got ${JSON.stringify(signedAt)})`);
  }
  return {
    schema: SSH_EVIDENCE_NAMESPACE,
    change: {
      host: bundle.change.host,
      repo: bundle.change.repo,
      pr: bundle.change.pr,
    },
    head_sha: bundle.change.head_sha,
    checked_sha: bundle.change.checked_sha,
    run_id: bundle.run.id,
    bundle_sha256: bundle.integrity.bundle_sha256,
    signed_by_actor: signedByActor,
    signed_at: signedAt,
  };
}

export function buildAuditPackSignaturePayload(input: {
  readonly change: ChangeId;
  readonly headSha: string;
  readonly landedSha: string | null;
  readonly ledgerHeadSeq: number;
  readonly ledgerHeadHash: string;
  readonly manifestSha256: string;
  readonly predicateSha256: string;
  readonly signedAt: string;
}): AuditPackSignaturePayload {
  if (!SHA_40_RE.test(input.headSha)) {
    throw new Error(`Audit-pack signing requires a full 40-char head SHA (got ${JSON.stringify(input.headSha)})`);
  }
  if (input.landedSha !== null && !SHA_40_RE.test(input.landedSha)) {
    throw new Error(`landedSha must be null or a 40-char lowercase hex SHA (got ${JSON.stringify(input.landedSha)})`);
  }
  if (!Number.isInteger(input.ledgerHeadSeq) || input.ledgerHeadSeq < 1) {
    throw new Error('ledgerHeadSeq must be a positive integer');
  }
  if (!SHA_64_RE.test(input.ledgerHeadHash)) {
    throw new Error('ledgerHeadHash must be a 64-char lowercase hex SHA-256 digest');
  }
  if (!SHA_64_RE.test(input.manifestSha256)) {
    throw new Error('manifestSha256 must be a 64-char lowercase hex SHA-256 digest');
  }
  if (!SHA_64_RE.test(input.predicateSha256)) {
    throw new Error('predicateSha256 must be a 64-char lowercase hex SHA-256 digest');
  }
  if (utcSeconds(input.signedAt) === null) {
    throw new Error(`signedAt must be a UTC ISO-8601 timestamp (got ${JSON.stringify(input.signedAt)})`);
  }
  return {
    schema: SSH_AUDIT_PACK_NAMESPACE,
    change: {
      host: input.change.host,
      owner: input.change.owner,
      repo: input.change.repo,
      number: input.change.number,
    },
    head_sha: input.headSha,
    landed_sha: input.landedSha,
    ledger_head_seq: input.ledgerHeadSeq,
    ledger_head_hash: input.ledgerHeadHash,
    manifest_sha256: input.manifestSha256,
    predicate_sha256: input.predicateSha256,
    signed_at: input.signedAt,
  };
}

export function buildAuditWindowSignaturePayload(input: {
  readonly tenantId: string;
  readonly scope: {
    readonly repo: string | null;
    readonly state: 'all' | 'open' | 'merged';
    readonly since: string | null;
    readonly until: string | null;
  };
  readonly prCount: number;
  readonly manifestSha256: string;
  readonly predicateSha256: string;
  readonly signedAt: string;
}): AuditWindowSignaturePayload {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(input.tenantId)) {
    throw new Error(`Invalid tenantId for audit-window signing: ${JSON.stringify(input.tenantId)}`);
  }
  if (!Number.isInteger(input.prCount) || input.prCount < 1) {
    throw new Error('prCount must be a positive integer');
  }
  if (!SHA_64_RE.test(input.manifestSha256)) {
    throw new Error('manifestSha256 must be a 64-char lowercase hex SHA-256 digest');
  }
  if (!SHA_64_RE.test(input.predicateSha256)) {
    throw new Error('predicateSha256 must be a 64-char lowercase hex SHA-256 digest');
  }
  if (utcSeconds(input.signedAt) === null) {
    throw new Error(`signedAt must be a UTC ISO-8601 timestamp (got ${JSON.stringify(input.signedAt)})`);
  }
  return {
    schema: SSH_AUDIT_WINDOW_NAMESPACE,
    tenant_id: input.tenantId,
    scope: {
      repo: input.scope.repo,
      state: input.scope.state,
      since: input.scope.since,
      until: input.scope.until,
    },
    pr_count: input.prCount,
    manifest_sha256: input.manifestSha256,
    predicate_sha256: input.predicateSha256,
    signed_at: input.signedAt,
  };
}

const ATTESTATION_KEYS = [
  'scheme',
  'namespace',
  'status',
  'verifiedBy',
  'keyFingerprint',
  'principal',
  'payloadSha256',
  'headSha',
] as const;

/** Validates an untrusted `OperatorAttestation` object, returning problem strings (empty when valid). */
export function validateOperatorAttestation(
  raw: unknown,
  path: string,
  expectedNamespace?: AttestationNamespace,
): string[] {
  const problems: string[] = [];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return [`${path}: expected an object`];
  }
  const o = raw as Record<string, unknown>;
  for (const k of Object.keys(o)) {
    if (!(ATTESTATION_KEYS as readonly string[]).includes(k)) {
      problems.push(`${path}.${k}: unexpected field`);
    }
  }
  for (const k of ATTESTATION_KEYS) {
    if (!(k in o)) problems.push(`${path}.${k}: missing`);
  }
  if ('scheme' in o && o.scheme !== SSH_ATTESTATION_SCHEME) {
    problems.push(`${path}.scheme: expected ${SSH_ATTESTATION_SCHEME}`);
  }
  if ('namespace' in o) {
    if (!(ATTESTATION_NAMESPACES as readonly unknown[]).includes(o.namespace)) {
      problems.push(`${path}.namespace: expected ${ATTESTATION_NAMESPACES.join(' or ')}`);
    } else if (expectedNamespace !== undefined && o.namespace !== expectedNamespace) {
      problems.push(`${path}.namespace: expected ${expectedNamespace}`);
    }
  }
  if ('status' in o && !(ATTESTATION_STATUSES as readonly unknown[]).includes(o.status)) {
    problems.push(`${path}.status: expected one of ${ATTESTATION_STATUSES.join(', ')}`);
  }
  if ('verifiedBy' in o && !(ATTESTATION_VERIFIERS as readonly unknown[]).includes(o.verifiedBy)) {
    problems.push(`${path}.verifiedBy: expected one of ${ATTESTATION_VERIFIERS.join(', ')}`);
  }
  if ('keyFingerprint' in o && (typeof o.keyFingerprint !== 'string' || !SSH_KEY_FINGERPRINT_RE.test(o.keyFingerprint))) {
    problems.push(`${path}.keyFingerprint: expected OpenSSH SHA-256 fingerprint (SHA256:...)`);
  }
  if ('principal' in o) {
    if (o.principal !== null && (typeof o.principal !== 'string' || !ATTESTATION_PRINCIPAL_RE.test(o.principal))) {
      problems.push(`${path}.principal: expected null or a non-PII principal label (no emails/@-mentions)`);
    }
  }
  if (o.status === 'verified' && o.principal === null) {
    problems.push(`${path}.principal: verified attestation requires a matched governed principal`);
  }
  if ((o.status === 'unverified' || o.status === 'invalid') && 'principal' in o && o.principal !== null) {
    problems.push(`${path}.principal: must be null when status is ${o.status}`);
  }
  if ('payloadSha256' in o && (typeof o.payloadSha256 !== 'string' || !SHA_64_RE.test(o.payloadSha256))) {
    problems.push(`${path}.payloadSha256: expected a 64-character lowercase hex SHA-256 digest`);
  }
  if ('headSha' in o && (typeof o.headSha !== 'string' || !SHA_40_RE.test(o.headSha))) {
    problems.push(`${path}.headSha: expected a 40-character lowercase hex commit SHA`);
  }
  return problems;
}

/**
 * Single source of truth for Hard Invariant #4: only an evidence-bundle attestation
 * verified by CI against a governed `allowed_signers` principal and bound to the
 * exact assessed 40-char commit SHA may establish evidence provenance.
 * Unsigned, judgment-namespace, or locally-verified (`verifiedBy: 'local'`)
 * attestations remain `claimed`.
 */
export function isCiVerifiedAttestationForCommit(
  attestation: OperatorAttestation | null | undefined,
  assessedSha: string | null,
): boolean {
  return (
    attestation !== null &&
    attestation !== undefined &&
    attestation.namespace === SSH_EVIDENCE_NAMESPACE &&
    attestation.status === 'verified' &&
    attestation.verifiedBy === 'ci' &&
    attestation.principal !== null &&
    assessedSha !== null &&
    attestation.headSha === assessedSha
  );
}
