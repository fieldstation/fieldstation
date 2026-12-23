import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import {
  EVIDENCE_BUNDLE_SCHEMA,
  SSH_ATTESTATION_SCHEME,
  SSH_EVIDENCE_NAMESPACE,
  SSH_JUDGMENT_NAMESPACE,
  auditorReport,
  buildEvidenceSignaturePayload,
  buildJudgmentSignaturePayload,
  buildLedger,
  canonicalSignaturePayload,
  canonicalize,
  evidenceBundleToCollectedItem,
  gradeEvidenceBundle,
  handoffReport,
  isCiVerifiedAttestationForCommit,
  readLedger,
  renderAuditorReport,
  renderHandoffReport,
  sealEvidenceBundle,
  serializeLedger,
  validateCollectedInput,
  validateOperatorAttestation,
  type CollectedInput,
  type OperatorAttestation,
  type TypedEntry,
  type VerificationEvidenceBundle,
} from '../src/index.ts';
import { A, BASE, gh, pb, workedInput } from './input-builder.ts';

const sha256Hex = (s: string) => createHash('sha256').update(s).digest('hex');
const deps = { sha256Hex, recordedBy: 'test' };
const VALID_FP = `SHA256:${'A'.repeat(43)}`;
const VALID_DIGEST = '1'.repeat(64);

function makeBundle(headSha = A, checkedSha = A): VerificationEvidenceBundle {
  return sealEvidenceBundle(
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
        id: 'verify-sig-1',
        kind: 'review',
        follows: null,
        started_at: '2026-10-12T10:10:00Z',
        ended_at: '2026-10-12T10:14:00Z',
        end: 'completed',
        change_verified: true,
      },
      execution: {
        executor_kind: 'claude-code',
        model: 'claude-sonnet-4-6',
        confinement: 'container',
        guarantees: {
          confined: true,
          fenced: true,
          captures_by_fieldstation: 1,
          passwords_hidden_count: 1,
          own_agent: false,
        },
        initiated_by: { actor_id: 'act-reviewer', github_login_hash: null, is_pr_author: false },
      },
      risk_and_scope: { depth: 'standard', tier: 'standard', matched_areas: [], skipped_reason: null },
      checks: [
        {
          id: 'chk-1',
          text_hash: sha256Hex('Checkout works'),
          source: 'ticket',
          outcome: 'passed',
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
}

describe('canonical SSH attestation payloads, validation, and Hard Invariants #1/#4 (Issue #26)', () => {
  test('builds deterministic JCS judgment and evidence payloads with hashed free text and zero PII', () => {
    const p1 = buildJudgmentSignaturePayload(
      {
        kind: 'sufficiency',
        change: { host: 'github.com', owner: 'acme', repo: 'pay', number: 42 },
        headSha: A,
        itemId: 'su-123456789abc',
        obligationId: 'ob-1',
        actorId: 'act-reviewer',
        runBy: 'person',
        value: 'human-confirmed-in-scope',
        coversWholeCriterion: true,
        scope: 'Reviewed checkout flow',
        reason: 'Matches ticket criteria',
        evidenceIds: ['ev-2', 'ev-1'],
        bundleSha256: VALID_DIGEST,
        signedAt: '2026-10-12T10:30:00Z',
      },
      sha256Hex,
    );
    assert.deepEqual(p1.evidence_ids, ['ev-1', 'ev-2']);
    assert.equal(p1.scope_sha256, sha256Hex('Reviewed checkout flow'));
    assert.equal(p1.reason_sha256, sha256Hex('Matches ticket criteria'));
    assert.equal(canonicalSignaturePayload(p1).includes('Reviewed checkout flow'), false);

    const bundle = makeBundle();
    const ep = buildEvidenceSignaturePayload(bundle, 'act-reviewer', '2026-10-12T10:31:00Z');
    assert.equal(ep.schema, SSH_EVIDENCE_NAMESPACE);
    assert.equal(ep.bundle_sha256, bundle.integrity.bundle_sha256);
    assert.equal(ep.head_sha, A);

    assert.throws(
      () =>
        buildJudgmentSignaturePayload(
          {
            kind: 'sufficiency',
            change: { host: 'github.com', owner: 'acme', repo: 'pay', number: 42 },
            headSha: 'short',
            itemId: 'su-1',
            obligationId: 'ob-1',
            actorId: 'act-1',
            runBy: 'person',
            value: 'needs-review',
            coversWholeCriterion: false,
            scope: 's',
            reason: 'r',
            signedAt: '2026-10-12T10:30:00Z',
          },
          sha256Hex,
        ),
      /40-char head SHA/,
    );
  });

  test('validates OperatorAttestation strictly and rejects PII, raw signatures, or mismatched headSha', () => {
    const good: OperatorAttestation = {
      scheme: SSH_ATTESTATION_SCHEME,
      namespace: SSH_JUDGMENT_NAMESPACE,
      status: 'verified',
      verifiedBy: 'ci',
      keyFingerprint: VALID_FP,
      principal: 'reviewer-ops',
      payloadSha256: VALID_DIGEST,
      headSha: A,
    };
    assert.deepEqual(validateOperatorAttestation(good, 'att'), []);

    assert.ok(validateOperatorAttestation({ ...good, principal: 'alice@example.com' }, 'att').some((m) => m.includes('non-PII principal')));
    assert.ok(validateOperatorAttestation({ ...good, principal: null }, 'att').some((m) => m.includes('requires a matched governed principal')));
    assert.ok(validateOperatorAttestation({ ...good, ssh_signature: '-----BEGIN SSH SIGNATURE-----' }, 'att').some((m) => m.includes('unexpected field')));
    assert.ok(validateOperatorAttestation({ ...good, keyFingerprint: 'MD5:aa:bb' }, 'att').some((m) => m.includes('keyFingerprint')));
    assert.ok(validateOperatorAttestation({ ...good, headSha: 'not-a-sha' }, 'att').some((m) => m.includes('headSha')));

    // Sufficiency entry with attestation.headSha != revision is refused by both validateCollectedInput and readLedger
    const badInput = structuredClone(workedInput()) as any;
    badInput.steps.splice(2, 0, {
      kind: 'operator',
      runBy: 'person',
      id: 'op-bad-att',
      at: '2026-10-12T10:35:00Z',
      found: [
        {
          type: 'sufficiency',
          id: 'su-bad',
          obligation: 'ob-1',
          actor: 'act-7',
          value: 'needs-review',
          scope: 's',
          revision: A,
          reason: 'r',
          evidence: [],
          coversWholeCriterion: false,
          at: pb('10:35:00'),
          attestation: { ...good, headSha: BASE },
        },
      ],
    });
    const checked = validateCollectedInput(badInput as CollectedInput);
    assert.equal(checked.ok, false);
    if (!checked.ok) {
      assert.match(checked.problems.join('\n'), /must match the judged revision SHA/);
    }
  });

  test('preserves Hard Invariant #4: unsigned and locally-verified bundles stay claimed; only CI-verified upgrades provenance (never sufficiency)', () => {
    const bundle = makeBundle(A, A);

    // 1. Unsigned bundle stays claimed
    const unsignedGrade = gradeEvidenceBundle(bundle, A);
    assert.equal(unsignedGrade.provenance, 'claimed');
    assert.equal(unsignedGrade.sufficiency, 'unknown');

    // 2. Locally verified bundle stays claimed (laptop cannot self-certify established)
    const localAtt: OperatorAttestation = {
      scheme: SSH_ATTESTATION_SCHEME,
      namespace: SSH_EVIDENCE_NAMESPACE,
      status: 'verified',
      verifiedBy: 'local',
      keyFingerprint: VALID_FP,
      principal: 'reviewer-ops',
      payloadSha256: VALID_DIGEST,
      headSha: A,
    };
    assert.equal(isCiVerifiedAttestationForCommit(localAtt, A), false);
    const localGrade = gradeEvidenceBundle(bundle, A, localAtt);
    assert.equal(localGrade.provenance, 'claimed');
    assert.equal(localGrade.sufficiency, 'unknown');

    // 3. CI-verified bundle for a DIFFERENT head SHA stays claimed
    const ciWrongHead: OperatorAttestation = { ...localAtt, verifiedBy: 'ci', headSha: BASE };
    assert.equal(isCiVerifiedAttestationForCommit(ciWrongHead, A), false);
    assert.equal(gradeEvidenceBundle(bundle, A, ciWrongHead).provenance, 'claimed');

    // 4. CI-verified bundle for exact served head SHA upgrades provenance to established (sufficiency stays unknown!)
    const ciAtt: OperatorAttestation = { ...localAtt, verifiedBy: 'ci', headSha: A };
    assert.equal(isCiVerifiedAttestationForCommit(ciAtt, A), true);
    const ciGrade = gradeEvidenceBundle(bundle, A, ciAtt);
    assert.equal(ciGrade.provenance, 'established');
    assert.equal(ciGrade.sufficiency, 'unknown');

    // 5. Verify ledger derivation + support.ts accept CI-verified attestation provenance and keep local-verified claimed
    const makeLedgerWithBundle = (att?: OperatorAttestation) => {
      const input = structuredClone(workedInput()) as any;
      const item = evidenceBundleToCollectedItem(bundle, {
        id: 'ev-bundle-1',
        ...(att !== undefined ? { attestation: att } : {}),
      });
      input.steps[1].found = [
        item,
        {
          type: 'link',
          id: 'lk-bundle-1',
          subject: { kind: 'evidence', evidence: 'ev-bundle-1', obligation: 'ob-1' },
          via: 'producer',
          actor: null,
          at: gh('09:56:00'),
        },
      ];
      const ledger = buildLedger(input, deps);
      const reread = readLedger(serializeLedger(ledger), deps);
      assert.deepEqual(reread.errors, []);
      const assess = (reread.entries as unknown as readonly TypedEntry[])
        .filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment' && e.obligation.id === 'ob-1')
        .at(-1)!;
      return assess.dimensions;
    };

    assert.equal(makeLedgerWithBundle(undefined).provenance.value, 'claimed');
    assert.equal(makeLedgerWithBundle(localAtt).provenance.value, 'claimed');
    assert.equal(makeLedgerWithBundle(ciAtt).provenance.value, 'established');
    assert.equal(makeLedgerWithBundle(ciAtt).sufficiency.value, 'unknown');

    // 6. Unserved or changed-build bundle stays `claimed` in ledger derivation even with CI-verified attestation
    const unservedBundle = sealEvidenceBundle(
      {
        ...bundle,
        change: { ...bundle.change, pr_head_served: false },
      },
      sha256Hex,
      true,
    );
    const makeLedgerWithCustomBundle = (customBundle: typeof bundle, att?: OperatorAttestation) => {
      const input = structuredClone(workedInput()) as any;
      const item = evidenceBundleToCollectedItem(customBundle, {
        id: 'ev-bundle-custom',
        ...(att !== undefined ? { attestation: att } : {}),
      });
      input.steps[1].found = [
        item,
        {
          type: 'link',
          id: 'lk-bundle-custom',
          subject: { kind: 'evidence', evidence: 'ev-bundle-custom', obligation: 'ob-1' },
          via: 'producer',
          actor: null,
          at: gh('09:56:00'),
        },
      ];
      const ledger = buildLedger(input, deps);
      const reread = readLedger(serializeLedger(ledger), deps);
      assert.deepEqual(reread.errors, []);
      return (reread.entries as unknown as readonly TypedEntry[])
        .filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment' && e.obligation.id === 'ob-1')
        .at(-1)!.dimensions;
    };
    assert.equal(makeLedgerWithCustomBundle(unservedBundle, ciAtt).provenance.value, 'claimed');

    // 7. Cross-namespace attestation (judgment namespace on evidence) is rejected and never upgrades provenance
    const wrongNsAtt: OperatorAttestation = { ...ciAtt, namespace: SSH_JUDGMENT_NAMESPACE };
    assert.equal(isCiVerifiedAttestationForCommit(wrongNsAtt, A), false);
    const unverifiedWithPrincipal: OperatorAttestation = {
      ...localAtt,
      status: 'unverified',
      principal: 'spoofed-principal',
    };
    assert.ok(
      validateOperatorAttestation(unverifiedWithPrincipal, 'att').some((m) => m.includes('must be null when status is unverified')),
    );
    assert.ok(
      validateOperatorAttestation(wrongNsAtt, 'att', SSH_EVIDENCE_NAMESPACE).some((m) => m.includes(SSH_EVIDENCE_NAMESPACE)),
    );
  });

  test('preserves Hard Invariant #1: author-signed judgment still fails independence and renders attestation in --full', () => {
    const input = structuredClone(workedInput()) as any;
    input.tenant.governed.roster = [{ actor: 'act-7', human: 'yes', ai: 'no', roles: ['reviewer'] }];
    input.tenant.governed.sufficiencyRules = [{ id: 'sr-1', role: 'reviewer' }];
    const ciAtt: OperatorAttestation = {
      scheme: SSH_ATTESTATION_SCHEME,
      namespace: SSH_JUDGMENT_NAMESPACE,
      status: 'verified',
      verifiedBy: 'ci',
      keyFingerprint: VALID_FP,
      principal: 'act-7',
      payloadSha256: VALID_DIGEST,
      headSha: A,
    };
    // act-7 is the PR author in workedInput()!
    input.steps.splice(2, 0, {
      kind: 'operator',
      runBy: 'person',
      id: 'op-author-signed',
      at: '2026-10-12T10:35:00Z',
      found: [
        {
          type: 'sufficiency',
          id: 'su-author-signed',
          obligation: 'ob-1',
          actor: 'act-7',
          value: 'human-confirmed-in-scope',
          scope: 'Author signed with hardware key',
          revision: A,
          reason: 'Still cannot self-approve',
          evidence: ['ev-1'],
          coversWholeCriterion: true,
          at: pb('10:35:00'),
          attestation: ciAtt,
        },
        {
          type: 'risk-accepted',
          id: 'ra-signed',
          obligation: 'ob-1',
          actor: 'act-7',
          scope: 'Minor UX polish',
          reason: 'Deferred to next sprint',
          at: pb('10:35:00'),
          attestation: ciAtt,
        },
      ],
    });

    const ledger = buildLedger(input as CollectedInput, deps);
    const reread = readLedger(serializeLedger(ledger), deps);
    assert.deepEqual(reread.errors, []);

    const report = auditorReport(reread);
    assert.equal(report.answers.unresolved.status, 'stated');
    if (report.answers.unresolved.status === 'stated') {
      assert.equal(report.answers.unresolved.facts.obligations[0]!.dimensions.sufficiency, 'unknown');
    }

    const md = renderAuditorReport(report);
    assert.match(md, new RegExp(`SSH attestation: \`verified\` \\(\`ci\`, \`${VALID_FP}\`, principal \`act-7\`\\)`));

    // Pre-merge HandoffReport also renders the attestation cleanly
    const openLedger = buildLedger({ ...input, steps: input.steps.slice(0, 3) } as CollectedInput, deps);
    const handoffMd = renderHandoffReport(handoffReport(openLedger));
    assert.match(handoffMd, new RegExp(`SSH attestation: \`verified\` \\(\`ci\`, \`${VALID_FP}\`, principal \`act-7\`\\)`));

    // Tampered attestation JSONL with extra raw signature field is rejected by readLedger
    const lines = serializeLedger(ledger).trimEnd().split('\n');
    const suIdx = lines.findIndex((l) => l.includes('"kind":"sufficiency"'));
    const parsedSu = JSON.parse(lines[suIdx]!) as Record<string, any>;
    parsedSu.attestation.raw_sig = 'forged';
    const { hash: _h, ...unhashed } = parsedSu;
    parsedSu.hash = sha256Hex(canonicalize(unhashed));
    lines[suIdx] = canonicalize(parsedSu);
    const badRead = readLedger(`${lines.join('\n')}\n`, deps);
    assert.ok(badRead.errors.some((e) => e.kind === 'unexpected-field' && e.message.includes('raw_sig')));
  });
});
