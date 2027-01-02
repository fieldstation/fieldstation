import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import {
  AUDIT_PACK_FILES,
  AUDIT_PACK_MANIFEST_SCHEMA,
  AUDIT_PACK_PREDICATE_TYPE,
  AUDIT_WINDOW_MANIFEST_SCHEMA,
  AUDIT_WINDOW_PREDICATE_TYPE,
  AUDIT_WINDOW_SUMMARY_SCHEMA,
  SSH_AUDIT_WINDOW_NAMESPACE,
  auditWindowPrRelDir,
  buildAuditWindowPrSummary,
  buildAuditWindowPredicate,
  buildAuditWindowSignaturePayload,
  buildAuditWindowSummary,
  compareChangeIds,
  normalizeWindowBound,
  renderAuditWindowSummaryMarkdown,
  sealAuditPackManifest,
  sealAuditWindowManifest,
  timestampWithinWindow,
  validateAuditWindowManifest,
  validateAuditWindowPredicate,
  validateAuditWindowSummary,
  type AuditPackPredicate,
  type AuditWindowManifestBody,
  type AuditWindowScope,
} from '../src/index.ts';

const sha256Hex = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');

const HEAD_1 = '1'.repeat(40);
const LANDED_1 = '2'.repeat(40);
const HEAD_2 = '3'.repeat(40);
const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);

function samplePrPack(
  repo: string,
  number: number,
  state: 'open' | 'merged',
  windowTimestamp: string,
  approved: 'yes' | 'no' | 'unknown',
) {
  const change = { host: 'github.com', owner: 'acme', repo, number };
  const predicate: AuditPackPredicate = {
    schema: AUDIT_PACK_PREDICATE_TYPE,
    generated_at: '2026-12-31T23:00:00Z',
    change,
    state,
    ledger: { entry_count: 10, head_seq: 9, head_hash: HASH_A, sha256: HASH_B },
    revision: {
      head_sha: state === 'merged' ? HEAD_1 : HEAD_2,
      head_signature: { verified: true, reason: 'valid' },
      landed:
        state === 'merged'
          ? {
              sha: LANDED_1,
              method: 'squash',
              relation: 'patch-equivalent-established',
              signature: { verified: true, reason: 'valid' },
            }
          : null,
    },
    segregation_of_duties: {
      independent_human_approval: approved,
      standing_approvals_for_head: approved === 'yes' ? 1 : 0,
      independent_human_approvers: approved === 'yes' ? 1 : 0,
      author_or_prompter_only: approved === 'no',
      all_ai_approvals: false,
    },
    ci_gates: { status: 'stated', total: 2, passed: 2, failed: 0, pending: 0, other: 0 },
    obligations: {
      status: 'stated',
      total: 1,
      resolved: approved === 'yes' ? 1 : 0,
      unresolved: approved === 'yes' ? 0 : 1,
      items: [
        {
          id: 'ob-1',
          policy: 'checkout',
          summary_label: approved === 'yes' ? 'observed' : 'unknown',
          unresolved: approved === 'yes' ? [] : ['sufficiency'],
          provenance: 'established',
          sufficiency: approved === 'yes' ? 'human-confirmed-in-scope' : 'unknown',
        },
      ],
    },
    behavioral_verification: {
      bundles_recorded: 1,
      ci_verified_bundles: 1,
      local_claimed_bundles: 0,
      latest_outcome: 'success',
    },
    not_known_count: approved === 'unknown' ? 1 : 0,
    attention_ids: approved === 'yes' ? [] : ['no-approval'],
  };
  const manifest = sealAuditPackManifest(
    {
      schema: AUDIT_PACK_MANIFEST_SCHEMA,
      exported_at: '2026-12-31T23:00:00Z',
      predicate_type: AUDIT_PACK_PREDICATE_TYPE,
      change,
      state,
      head_sha: predicate.revision.head_sha,
      landed_sha: predicate.revision.landed?.sha ?? null,
      ledger_head: { seq: 9, hash: HASH_A },
      files: AUDIT_PACK_FILES.map((path) => ({ path, sha256: HASH_B, bytes: 100 })),
    },
    sha256Hex,
  );
  return buildAuditWindowPrSummary({ manifest, predicate, windowTimestamp });
}

describe('pure multi-PR / release-window SOC 2 CC8.1 audit-window contracts', () => {
  test('normalizes date/timestamp bounds and evaluates window inclusion cleanly', () => {
    assert.equal(normalizeWindowBound('2026-10-01', 'since'), '2026-10-01T00:00:00Z');
    assert.equal(normalizeWindowBound('2026-12-31', 'until'), '2026-12-31T23:59:59Z');
    assert.equal(normalizeWindowBound('2026-10-01T08:30:00Z', 'since'), '2026-10-01T08:30:00Z');
    assert.equal(normalizeWindowBound('2026-02-30', 'since'), null);
    assert.equal(normalizeWindowBound('not-a-date', 'until'), null);

    assert.equal(timestampWithinWindow('2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z', '2026-12-31T23:59:59Z'), true);
    assert.equal(timestampWithinWindow('2026-09-30T23:59:59Z', '2026-10-01T00:00:00Z', '2026-12-31T23:59:59Z'), false);
    assert.equal(timestampWithinWindow('2027-01-01T00:00:00Z', '2026-10-01T00:00:00Z', '2026-12-31T23:59:59Z'), false);
  });

  test('builds deterministic rollup summary, predicate, Markdown, sealed manifest, and SSH signature payload', () => {
    const prB = samplePrPack('shop', 10, 'merged', '2026-12-20T09:45:00Z', 'yes');
    const prA = samplePrPack('api', 3, 'open', '2026-12-21T10:00:00Z', 'unknown');
    assert.ok(compareChangeIds(prA.change, prB.change) < 0);
    assert.equal(auditWindowPrRelDir(prB.change), 'prs/github.com/acme/shop/10');

    const scope: AuditWindowScope = {
      repo: null,
      state: 'all',
      since: '2026-10-01T00:00:00Z',
      until: '2026-12-31T23:59:59Z',
    };

    const summary = buildAuditWindowSummary({
      generatedAt: '2026-12-31T23:00:00Z',
      tenantId: 'acme',
      scope,
      prs: [prB, prA],
    });
    assert.equal(summary.schema, AUDIT_WINDOW_SUMMARY_SCHEMA);
    assert.deepEqual(
      summary.prs.map((p) => `${p.change.repo}#${p.change.number}`),
      ['api#3', 'shop#10'],
    );
    assert.equal(summary.rollup.total_prs, 2);
    assert.equal(summary.rollup.merged_prs, 1);
    assert.equal(summary.rollup.open_prs, 1);
    assert.equal(summary.rollup.independent_human_approved_prs, 1);
    assert.equal(summary.rollup.unknown_approval_prs, 1);
    assert.equal(summary.rollup.landed_verified_prs, 1);
    assert.equal(summary.rollup.ci_all_passed_prs, 2);
    assert.equal(summary.rollup.obligations_resolved, 1);
    assert.equal(summary.rollup.obligations_unresolved, 1);
    assert.equal(summary.rollup.prs_with_unresolved_obligations, 1);
    assert.deepEqual(validateAuditWindowSummary(summary), []);

    const predicate = buildAuditWindowPredicate({
      generatedAt: '2026-12-31T23:00:00Z',
      tenantId: 'acme',
      scope,
      prs: [prB, prA],
    });
    assert.equal(predicate.schema, AUDIT_WINDOW_PREDICATE_TYPE);
    assert.deepEqual(validateAuditWindowPredicate(predicate), []);

    const md = renderAuditWindowSummaryMarkdown(summary);
    assert.match(md, /# SOC 2 CC8\.1 Audit Window Summary/);
    assert.match(md, /`acme\/api#3`/);
    assert.match(md, /`acme\/shop#10`/);
    assert.equal(md.includes('\r'), false);

    const body: AuditWindowManifestBody = {
      schema: AUDIT_WINDOW_MANIFEST_SCHEMA,
      exported_at: '2026-12-31T23:00:00Z',
      predicate_type: AUDIT_WINDOW_PREDICATE_TYPE,
      tenant_id: 'acme',
      scope,
      pr_count: 2,
      prs: summary.prs.map((p) => ({
        change: p.change,
        path: p.path,
        state: p.state,
        window_timestamp: p.window_timestamp,
        head_sha: p.head_sha,
        landed_sha: p.landed_sha,
        ledger_head: p.ledger_head,
        pack_manifest_sha256: p.pack_manifest_sha256,
      })),
      files: [
        { path: 'attestation-predicate.json', sha256: HASH_A, bytes: 10 },
        { path: 'summary.json', sha256: HASH_B, bytes: 20 },
        { path: 'summary.md', sha256: HASH_A, bytes: 30 },
      ],
    };
    const manifest = sealAuditWindowManifest(body, sha256Hex);
    assert.deepEqual(validateAuditWindowManifest(manifest, sha256Hex), []);

    // Tampered digest fails validation
    const tampered = { ...manifest, pr_count: 1 };
    assert.ok(validateAuditWindowManifest(tampered, sha256Hex).length > 0);

    // Signature payload binds manifest + predicate + scope + pr_count
    const sigPayload = buildAuditWindowSignaturePayload({
      tenantId: 'acme',
      scope,
      prCount: 2,
      manifestSha256: manifest.integrity.manifest_sha256,
      predicateSha256: HASH_A,
      signedAt: '2026-12-31T23:00:00Z',
    });
    assert.equal(sigPayload.schema, SSH_AUDIT_WINDOW_NAMESPACE);
    assert.equal(sigPayload.pr_count, 2);
  });
});
