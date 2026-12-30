import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import {
  AUDIT_PACK_FILES,
  AUDIT_PACK_MANIFEST_SCHEMA,
  AUDIT_PACK_PREDICATE_TYPE,
  EVIDENCE_BUNDLE_SCHEMA,
  SSH_ATTESTATION_SCHEME,
  SSH_AUDIT_PACK_NAMESPACE,
  SSH_EVIDENCE_NAMESPACE,
  buildAuditPackPredicate,
  buildAuditPackSignaturePayload,
  buildLedger,
  evidenceBundleToCollectedItem,
  readLedger,
  sealAuditPackManifest,
  sealEvidenceBundle,
  serializeLedger,
  validateAuditPackManifest,
  validateAuditPackPredicate,
  type AuditPackManifestBody,
  type CollectedInput,
  type OperatorAttestation,
} from '../src/index.ts';
import { A, C, gh, pb, workedInput } from './input-builder.ts';

const sha256Hex = (s: string) => createHash('sha256').update(s).digest('hex');
const deps = { sha256Hex, recordedBy: 'test' };
const VALID_FP = `SHA256:${'A'.repeat(43)}`;

function makeBundleItem(
  runId: string,
  headSha: string,
  checkedSha: string,
  outcome: 'passed' | 'failed',
  att?: OperatorAttestation,
) {
  const bundle = sealEvidenceBundle(
    {
      schema: EVIDENCE_BUNDLE_SCHEMA,
      exported_at: '2026-10-12T10:15:00Z',
      change: {
        host: 'github.com',
        repo: 'acme/pay',
        pr: 42,
        head_sha: headSha,
        checked_sha: checkedSha,
        build_state: 'known',
        pr_head_served: checkedSha === headSha,
      },
      run: {
        id: runId,
        kind: 'review',
        follows: null,
        started_at: '2026-10-12T10:10:00Z',
        ended_at: '2026-10-12T10:14:00Z',
        end: 'completed',
        change_verified: outcome === 'passed',
      },
      execution: {
        executor_kind: 'claude-code',
        model: 'claude-sonnet-4-6',
        confinement: 'container',
        guarantees: {
          confined: true,
          fenced: false,
          captures_by_fieldstation: 1,
          passwords_hidden_count: 1,
          own_agent: false,
        },
        initiated_by: {
          actor_id: 'act-reviewer',
          github_login_hash: sha256Hex('reviewer'),
          is_pr_author: false,
        },
      },
      risk_and_scope: {
        depth: 'standard',
        tier: 'high',
        matched_areas: [{ name: 'pay', risk: 'high' }],
        skipped_reason: null,
      },
      checks: [
        {
          id: 'chk-1',
          text_hash: sha256Hex('Check 1'),
          source: 'ticket',
          outcome,
          basis: 'seen',
          evidence_hashes: [sha256Hex('png-1')],
        },
      ],
      limits: [],
      findings: [],
      human_post: null,
    },
    sha256Hex,
    true,
  );
  return evidenceBundleToCollectedItem(bundle, {
    id: `bundle-${runId}`,
    ...(att !== undefined ? { attestation: att } : {}),
  });
}

describe('pure audit-pack manifest, actions/attest predicate, and signing payload', () => {
  test('builds deterministic SOC 2 CC8.1 predicate for merged and open ledgers, including SoD, behavioral bundles, and multi-suite CI gates', () => {
    // 1. Merged ledger with multi-suite CI checks sharing a job name (one failing, one passing)
    //    plus CI-verified, local-claimed, retracted, and stale-SHA behavioral bundles
    const ciAtt: OperatorAttestation = {
      scheme: SSH_ATTESTATION_SCHEME,
      namespace: SSH_EVIDENCE_NAMESPACE,
      status: 'verified',
      verifiedBy: 'ci',
      keyFingerprint: VALID_FP,
      principal: 'bob-reviewer',
      payloadSha256: '1'.repeat(64),
      headSha: A,
    };

    const rawMerged = structuredClone(workedInput()) as any;
    // Add two distinct suites both named "test": suite-1 fails, suite-2 succeeds -> must NOT collapse!
    rawMerged.steps[1].found.push(
      {
        type: 'evidence',
        id: 'ev-suite-1',
        kind: 'check-run',
        name: 'test',
        outcome: 'failure',
        asserts: 'Suite 1 test failed',
        run: { source: 'actions', sha: A, event: 'push', suite: 'suite-1' },
        producer: { identifiedBy: 'platform', name: 'github-actions', runner: 'repo-workflow' },
        poster: null,
        locator: 'https://github.com/acme/pay/actions/runs/1/job/1',
        contentHash: sha256Hex('ev-suite-1'),
        at: gh('09:51:00'),
      },
      {
        type: 'evidence',
        id: 'ev-suite-2',
        kind: 'check-run',
        name: 'test',
        outcome: 'success',
        asserts: 'Suite 2 test passed',
        run: { source: 'actions', sha: A, event: 'push', suite: 'suite-2' },
        producer: { identifiedBy: 'platform', name: 'github-actions', runner: 'repo-workflow' },
        poster: null,
        locator: 'https://github.com/acme/pay/actions/runs/2/job/2',
        contentHash: sha256Hex('ev-suite-2'),
        at: gh('09:52:00'),
      },
      makeBundleItem('ci-ok', A, A, 'passed', ciAtt),
      makeBundleItem('local-stale', A, C, 'failed'),
      makeBundleItem('retracted-run', A, A, 'failed'),
    );
    // Retract `bundle-retracted-run` before merge
    rawMerged.steps.splice(2, 0, {
      kind: 'operator',
      runBy: 'person',
      id: 'op-retract-bundle',
      at: '2026-10-12T10:35:00Z',
      found: [
        {
          type: 'correction',
          id: 'co-retract-bundle',
          corrects: 'bundle-retracted-run',
          action: 'retract',
          actor: 'act-7',
          reason: 'Superseded by ci-ok run',
          at: pb('10:35:00'),
        },
      ],
    });

    const mergedBuilt = buildLedger(rawMerged as CollectedInput, deps);
    const mergedText = serializeLedger(mergedBuilt);
    const mergedLedger = readLedger(mergedText, deps);
    assert.deepEqual(mergedLedger.errors, []);

    const mergedPred = buildAuditPackPredicate(mergedLedger, {
      ledgerSha256: sha256Hex(mergedText),
      generatedAt: '2026-10-12T12:00:00Z',
    });
    assert.equal(mergedPred.schema, AUDIT_PACK_PREDICATE_TYPE);
    assert.equal(mergedPred.state, 'merged');
    assert.equal(mergedPred.revision.head_sha, A);
    assert.ok(mergedPred.revision.landed !== null);
    // AI bot approval only -> independent_human_approval is 'no', all_ai_approvals is true
    assert.equal(mergedPred.segregation_of_duties.independent_human_approval, 'no');
    assert.equal(mergedPred.segregation_of_duties.all_ai_approvals, true);
    // Multi-suite failure must be preserved (never collapsed by job name)
    assert.ok(mergedPred.ci_gates.failed >= 1, 'distinct check suites with same name must not collapse failure');
    assert.equal(mergedPred.ci_gates.total, mergedPred.ci_gates.passed + mergedPred.ci_gates.failed + mergedPred.ci_gates.pending + mergedPred.ci_gates.other);
    // Retracted bundle excluded; ci-ok is CI-verified, local-stale is local-claimed; latest_outcome reflects current served head (ci-ok = success)
    assert.equal(mergedPred.behavioral_verification.bundles_recorded, 2);
    assert.equal(mergedPred.behavioral_verification.ci_verified_bundles, 1);
    assert.equal(mergedPred.behavioral_verification.local_claimed_bundles, 1);
    assert.equal(mergedPred.behavioral_verification.latest_outcome, 'success');
    assert.deepEqual(validateAuditPackPredicate(mergedPred), []);

    // 2. Open ledger with unreached reviews -> independent_human_approval stays honestly 'unknown' (Hard Invariant #2)
    const openRaw = structuredClone(workedInput()) as any;
    const openSteps = openRaw.steps.filter((s: { found?: { type: string }[] }) => !(s.found ?? []).some((i) => i.type === 'merge'));
    openSteps[0].found = openSteps[0].found.filter((i: { type: string }) => i.type !== 'review');
    const reviewsGap = { request: 'GET /pulls/42/reviews', result: 'error', status: 500, affects: { kind: 'reviews' } };
    for (const s of openSteps) {
      if (s.kind === 'collection') s.unreached = [reviewsGap];
    }
    // Add only a stale-SHA bundle -> latest_outcome must be 'none', never reporting stale pass as current
    openSteps[1].found.push(makeBundleItem('stale-only', A, C, 'passed'));
    const openInput = { ...openRaw, steps: openSteps } as CollectedInput;
    const openBuilt = buildLedger(openInput, deps);
    const openText = serializeLedger(openBuilt);
    const openLedger = readLedger(openText, deps);
    assert.deepEqual(openLedger.errors, []);

    const openPred = buildAuditPackPredicate(openLedger, {
      ledgerSha256: sha256Hex(openText),
      generatedAt: '2026-10-12T11:30:00Z',
    });
    assert.equal(openPred.state, 'open');
    assert.equal(openPred.revision.landed, null);
    assert.equal(openPred.segregation_of_duties.independent_human_approval, 'unknown');
    assert.equal(openPred.behavioral_verification.bundles_recorded, 1);
    assert.equal(openPred.behavioral_verification.latest_outcome, 'none');
    assert.deepEqual(validateAuditPackPredicate(openPred), []);
  });

  test('seals and validates manifests and predicates, rejecting tampering, ANSI/control chars, and malformed sub-sections', () => {
    const body: AuditPackManifestBody = {
      schema: AUDIT_PACK_MANIFEST_SCHEMA,
      exported_at: '2026-12-29T12:00:00Z',
      predicate_type: AUDIT_PACK_PREDICATE_TYPE,
      change: { host: 'github.com', owner: 'acme', repo: 'shop', number: 42 },
      state: 'open',
      head_sha: A,
      landed_sha: null,
      ledger_head: { seq: 10, hash: 'a'.repeat(64) },
      files: AUDIT_PACK_FILES.map((path, i) => ({
        path,
        sha256: String(i + 1).repeat(64),
        bytes: 128 + i,
      })),
    };

    const sealed = sealAuditPackManifest(body, sha256Hex);
    assert.match(sealed.integrity.manifest_sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(validateAuditPackManifest(sealed, sha256Hex), []);

    // Tampering any field breaks manifest_sha256 validation
    assert.ok(validateAuditPackManifest({ ...sealed, state: 'merged' }, sha256Hex).some((e) => e.includes('digest mismatch')));

    // Open state with non-null landed_sha rejected
    const badOpenLanded = sealAuditPackManifest({ ...body, landed_sha: A }, sha256Hex);
    assert.ok(validateAuditPackManifest(badOpenLanded, sha256Hex).some((e) => e.includes('must be null when state is "open"')));

    // Control chars / ANSI escapes in change rejected
    const ansiChange = sealAuditPackManifest(
      { ...body, change: { ...body.change, repo: 'shop\x1b[31m' } },
      sha256Hex,
    );
    assert.ok(validateAuditPackManifest(ansiChange, sha256Hex).some((e) => e.includes('manifest.change')));

    // Missing required file entry fails validation
    const missingFile = sealAuditPackManifest({ ...body, files: body.files.slice(0, 3) }, sha256Hex);
    assert.ok(validateAuditPackManifest(missingFile, sha256Hex).some((e) => e.includes('missing required entry')));

    // Negative tests for validateAuditPackPredicate across all sub-sections
    const mergedBuilt = buildLedger(workedInput(), deps);
    const mergedText = serializeLedger(mergedBuilt);
    const validPred = buildAuditPackPredicate(readLedger(mergedText, deps), {
      ledgerSha256: sha256Hex(mergedText),
      generatedAt: '2026-10-12T12:00:00Z',
    });
    assert.ok(validateAuditPackPredicate({ ...validPred, revision: null }).some((e) => e.includes('predicate.revision')));
    assert.ok(validateAuditPackPredicate({ ...validPred, ci_gates: { ...validPred.ci_gates, total: 999 } }).some((e) => e.includes('predicate.ci_gates')));
    assert.ok(validateAuditPackPredicate({ ...validPred, obligations: { ...validPred.obligations, items: 'bad' } }).some((e) => e.includes('predicate.obligations')));
    assert.ok(validateAuditPackPredicate({ ...validPred, behavioral_verification: { ...validPred.behavioral_verification, latest_outcome: 'bogus' } }).some((e) => e.includes('predicate.behavioral_verification')));
    assert.ok(validateAuditPackPredicate({ ...validPred, segregation_of_duties: { ...validPred.segregation_of_duties, standing_approvals_for_head: -1 } }).some((e) => e.includes('predicate.segregation_of_duties')));

    // Signing payload enforces 40-char head SHA, 64-char digests, and UTC timestamp
    const sigPayload = buildAuditPackSignaturePayload({
      change: body.change,
      headSha: A,
      landedSha: null,
      ledgerHeadSeq: 10,
      ledgerHeadHash: 'a'.repeat(64),
      manifestSha256: sealed.integrity.manifest_sha256,
      predicateSha256: '4'.repeat(64),
      signedAt: '2026-12-29T12:00:00Z',
    });
    assert.equal(sigPayload.schema, SSH_AUDIT_PACK_NAMESPACE);
    assert.throws(
      () =>
        buildAuditPackSignaturePayload({
          change: body.change,
          headSha: 'short',
          landedSha: null,
          ledgerHeadSeq: 10,
          ledgerHeadHash: 'a'.repeat(64),
          manifestSha256: sealed.integrity.manifest_sha256,
          predicateSha256: '4'.repeat(64),
          signedAt: '2026-12-29T12:00:00Z',
        }),
      /40-char head SHA/,
    );
  });
});
