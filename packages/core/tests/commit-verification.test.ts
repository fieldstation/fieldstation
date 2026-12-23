import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import {
  UNKNOWN_COMMIT_VERIFICATION,
  auditorReport,
  buildLedger,
  canonicalize,
  handoffBrief,
  handoffReport,
  readLedger,
  renderAuditorReport,
  renderHandoffReport,
  serializeLedger,
  validateCollectedInput,
  type CollectedInput,
  type CommitItem,
  type TypedEntry,
} from '../src/index.ts';
import { A, BASE, C, producer, workedInput } from './input-builder.ts';

const sha256Hex = (s: string) => createHash('sha256').update(s).digest('hex');
const deps = { sha256Hex, recordedBy: 'test' };

function mutable<T>(v: T): T {
  return structuredClone(v);
}

function setCommitVerification(input: CollectedInput, sha: string, verification: unknown): CollectedInput {
  const copy = mutable(input);
  let found = false;
  for (const step of copy.steps) {
    if (step.kind === 'governance') continue;
    for (const item of step.found) {
      if (item.type === 'commit' && item.sha === sha) {
        (item as { verification?: unknown }).verification = verification;
        found = true;
      }
    }
  }
  if (!found) {
    // Append a second commit revision on step 1 when testing multiple commit signature states.
    const step1 = copy.steps[1]!;
    if (step1.kind === 'collection') {
      (step1.found as unknown[]).push({
        type: 'commit',
        sha,
        tree: '7ee2'.repeat(10),
        parents: [BASE],
        at: producer('10:20:00'),
        verification,
      });
    }
  }
  return copy;
}

function openInput(input: CollectedInput): CollectedInput {
  const copy = mutable(input);
  // Drop the final merge step to exercise pre-merge HandoffReport.
  return { ...copy, steps: copy.steps.slice(0, 2) };
}

describe('commit signature verification metadata (Issue #29)', () => {
  test('validates, persists, round-trips through JSONL, and renders verified, unverified, and unknown commits deterministically', () => {
    const withSigs = setCommitVerification(
      setCommitVerification(workedInput(), A, { verified: true, reason: 'valid' }),
      C,
      { verified: false, reason: 'unsigned' },
    );
    const checked = validateCollectedInput(withSigs);
    assert.deepEqual(checked.ok ? [] : checked.problems, []);

    const ledger = buildLedger(withSigs, deps);
    const jsonl = serializeLedger(ledger);
    const reread = readLedger(jsonl, deps);
    assert.deepEqual(reread.errors, []);

    const revisions = (reread.entries as unknown as readonly TypedEntry[]).filter(
      (e): e is TypedEntry<'revision'> => e.kind === 'revision',
    );
    assert.deepEqual(revisions.find((r) => r.sha === A)?.verification, { verified: true, reason: 'valid' });
    assert.deepEqual(revisions.find((r) => r.sha === C)?.verification, { verified: false, reason: 'unsigned' });

    const auditor = auditorReport(reread);
    assert.equal(auditor.answers.changed.status, 'stated');
    if (auditor.answers.changed.status === 'stated') {
      assert.deepEqual(auditor.answers.changed.facts.revisions.find((r) => r.sha === A)?.verification, {
        verified: true,
        reason: 'valid',
      });
      assert.deepEqual(auditor.answers.changed.facts.revisions.find((r) => r.sha === C)?.verification, {
        verified: false,
        reason: 'unsigned',
      });
    }
    const auditorMd = renderAuditorReport(auditor);
    assert.match(auditorMd, /signature `verified` \(`valid`\)/);
    assert.match(auditorMd, /signature `unverified` \(`unsigned`\)/);

    // Pre-merge HandoffReport also exposes head commit and revision verification
    const openLedger = buildLedger(openInput(withSigs), deps);
    const handoff = handoffReport(openLedger);
    assert.equal(handoff.answers.underReview.status, 'stated');
    if (handoff.answers.underReview.status === 'stated') {
      assert.deepEqual(handoff.answers.underReview.facts.commit?.verification, { verified: true, reason: 'valid' });
      assert.deepEqual(handoff.answers.underReview.facts.revisions.find((r) => r.sha === A)?.verification, {
        verified: true,
        reason: 'valid',
      });
    }
    const handoffMd = renderHandoffReport(handoff);
    assert.match(handoffMd, /Its commit: tree `[^`]+`, signature `verified` \(`valid`\)/);
  });

  test('legacy commits without verification omit the field from JSONL and surface unknown in reports', () => {
    const ledger = buildLedger(workedInput(), deps);
    const revA = (ledger.entries as unknown as readonly TypedEntry[]).find(
      (e): e is TypedEntry<'revision'> => e.kind === 'revision' && e.sha === A,
    )!;
    assert.equal('verification' in revA, false, 'legacy commit input must not alter revision JSONL schema');

    const auditor = auditorReport(ledger);
    assert.equal(auditor.answers.changed.status, 'stated');
    if (auditor.answers.changed.status === 'stated') {
      assert.deepEqual(
        auditor.answers.changed.facts.revisions.find((r) => r.sha === A)?.verification,
        UNKNOWN_COMMIT_VERIFICATION,
      );
    }
    assert.match(renderAuditorReport(auditor), /signature `unknown`/);
  });

  test('rejects PII/signature blobs and malformed verification fields in validateCollectedInput and readLedger', () => {
    const badInputs: readonly [string, unknown, RegExp][] = [
      ['extra signature blob', { verified: true, reason: 'valid', signature: '-----BEGIN PGP SIGNATURE-----' }, /unexpected field/],
      ['extra payload with email', { verified: true, reason: 'valid', payload: 'author Alice <alice@example.com>' }, /unexpected field/],
      ['non-boolean verified', { verified: 'yes', reason: 'valid' }, /expected true, false, or "unknown"/],
      ['email in reason', { verified: false, reason: 'alice@example.com' }, /reason slug/],
      ['uppercase/space reason', { verified: false, reason: 'Bad Reason' }, /reason slug/],
      ['unknown verified with non-unknown reason', { verified: 'unknown', reason: 'valid' }, /must be "unknown"/],
      ['non-object verification', 'valid', /expected an object/],
    ];

    for (const [label, badVal, pattern] of badInputs) {
      const checked = validateCollectedInput(setCommitVerification(workedInput(), A, badVal));
      assert.equal(checked.ok, false, `expected validation failure for ${label}`);
      if (!checked.ok) {
        assert.match(checked.problems.join('\n'), pattern, label);
      }
    }

    // Tampered JSONL ledger containing extra PII/signature key on revision is rejected by readLedger
    const validLedger = buildLedger(setCommitVerification(workedInput(), A, { verified: true, reason: 'valid' }), deps);
    const lines = serializeLedger(validLedger).trimEnd().split('\n');
    const revIdx = lines.findIndex((l) => l.includes('"kind":"revision"'));
    assert.ok(revIdx >= 0);
    const parsedRev = JSON.parse(lines[revIdx]!) as Record<string, unknown>;
    parsedRev.verification = { verified: true, reason: 'valid', signature: 'ssh-blob' };
    const { hash: _h, ...unhashed } = parsedRev;
    parsedRev.hash = sha256Hex(canonicalize(unhashed));
    lines[revIdx] = canonicalize(parsedRev);
    const badRead = readLedger(`${lines.join('\n')}\n`, deps);
    assert.ok(badRead.errors.some((e) => e.kind === 'unexpected-field' && e.message.includes('signature')));
  });

  test('is strictly informational: never alters flags, obligation dimensions, or attention items (Hard Invariants #1-#2)', () => {
    const baseline = buildLedger(workedInput(), deps);
    const signed = buildLedger(
      setCommitVerification(
        setCommitVerification(workedInput(), A, { verified: true, reason: 'valid' }),
        C,
        { verified: true, reason: 'valid' },
      ),
      deps,
    );
    const unsigned = buildLedger(
      setCommitVerification(
        setCommitVerification(workedInput(), A, { verified: false, reason: 'unsigned' }),
        C,
        { verified: false, reason: 'unsigned' },
      ),
      deps,
    );

    const aBase = auditorReport(baseline);
    const aSigned = auditorReport(signed);
    const aUnsigned = auditorReport(unsigned);
    assert.deepEqual(aSigned.flags.map((f) => [f.id, f.state]), aBase.flags.map((f) => [f.id, f.state]));
    assert.deepEqual(aUnsigned.flags.map((f) => [f.id, f.state]), aBase.flags.map((f) => [f.id, f.state]));
    assert.equal(aSigned.answers.unresolved.status, aBase.answers.unresolved.status);
    if (aSigned.answers.unresolved.status === 'stated' && aBase.answers.unresolved.status === 'stated') {
      assert.deepEqual(
        aSigned.answers.unresolved.facts.obligations.map((o) => o.dimensions),
        aBase.answers.unresolved.facts.obligations.map((o) => o.dimensions),
      );
    }

    const hBase = handoffBrief(handoffReport(buildLedger(openInput(workedInput()), deps)));
    const hSigned = handoffBrief(handoffReport(buildLedger(openInput(setCommitVerification(workedInput(), A, { verified: true, reason: 'valid' })), deps)));
    assert.deepEqual(hSigned.attention.map((x) => x.id), hBase.attention.map((x) => x.id));
    assert.equal(hSigned.required.status, hBase.required.status);
  });

  test('explicit unknown CommitItem verification is accepted and preserved', () => {
    const withUnknown = setCommitVerification(workedInput(), A, { verified: 'unknown', reason: 'unknown' });
    const checked = validateCollectedInput(withUnknown);
    assert.deepEqual(checked.ok ? [] : checked.problems, []);
    const item = withUnknown.steps[0]!.kind === 'collection'
      ? (withUnknown.steps[0]!.found.find((i): i is CommitItem => i.type === 'commit' && i.sha === A))
      : undefined;
    assert.deepEqual(item?.verification, { verified: 'unknown', reason: 'unknown' });
  });
});
