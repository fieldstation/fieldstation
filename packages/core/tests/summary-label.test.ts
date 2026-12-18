import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import {
  claims,
  evidenceBases,
  obligationAuthorities,
  provenances,
  revisionApplicabilities,
  sufficiencies,
  type EvidenceDimensions,
} from '../src/evidence/dimensions.ts';
import { summaryLabel, summaryLabels, type SummaryLabel } from '../src/evidence/summary-label.ts';

// The mapping is ADR 0004. Changing it is an invariant change (AGENTS.md).

// The one fully evidenced state: a human-confirmed, approved trusted check at the matching revision.
const confirmedTrustedCheck: EvidenceDimensions = {
  authority: 'approved-requirement',
  claim: 'reported-pass',
  basis: 'approved-trusted-check-result',
  provenance: 'established',
  revision: 'match-established',
  sufficiency: 'human-confirmed-in-scope',
};

function label(changes: Partial<EvidenceDimensions>): SummaryLabel {
  return summaryLabel({ ...confirmedTrustedCheck, ...changes });
}

describe('summary label rules', () => {
  test('a claim that contradicts its evidence basis is unknown', () => {
    assert.equal(label({ claim: 'unaddressed', basis: 'assertion-only' }), 'unknown');
    assert.equal(label({ claim: 'blocked-or-not-assessed', basis: 'artifact-with-claim' }), 'unknown');
  });

  test('no evidence is missing, whatever else is recorded', () => {
    assert.equal(label({ basis: 'none' }), 'missing');
    assert.equal(label({ claim: 'unaddressed', basis: 'none', revision: 'unknown', provenance: 'unknown' }), 'missing');
  });

  test('evidence from a mismatched revision is stale, never carried forward', () => {
    assert.equal(label({ revision: 'mismatch-established' }), 'stale');
  });

  test('unknown revision is neither observed nor stale', () => {
    assert.equal(label({ revision: 'unknown' }), 'unknown');
  });

  test('unknown provenance is unknown', () => {
    assert.equal(label({ provenance: 'unknown' }), 'unknown');
  });

  test('evidence judged insufficient is missing', () => {
    assert.equal(label({ sufficiency: 'insufficient' }), 'missing');
  });

  test('a human-confirmed approved trusted check at the matching revision is observed', () => {
    assert.equal(label({}), 'observed');
  });

  test('a passing trusted check proves its assertions, not the obligation: unconfirmed sufficiency is inferred', () => {
    assert.equal(label({ sufficiency: 'needs-review' }), 'inferred');
    assert.equal(label({ sufficiency: 'unknown' }), 'inferred');
  });

  test('a human-confirmed artifact is inferred, not observed', () => {
    assert.equal(label({ basis: 'artifact-with-claim' }), 'inferred');
  });

  test('an assertion is inferred at best', () => {
    assert.equal(label({ basis: 'assertion-only' }), 'inferred');
  });

  test('claimed provenance is inferred, not observed', () => {
    assert.equal(label({ provenance: 'claimed' }), 'inferred');
  });

  test('a reported failure is labelled like any other claim', () => {
    assert.equal(label({ claim: 'reported-failure' }), 'observed');
  });

  test('an obligation with no recorded authorizer has unknown authority, which the label ignores', () => {
    assert.ok(obligationAuthorities.includes('unknown'));
    assert.equal(label({ authority: 'unknown' }), 'observed');
  });
});

// Each rule test above changes one dimension, so none of them reaches a state that
// two rules match. These do. Pairs that give the same label, or can't both match,
// are left out.
describe('when two rules match, the earlier one wins', () => {
  const cases: [name: string, changes: Partial<EvidenceDimensions>, expected: SummaryLabel][] = [
    [
      'rule 1 over 3: a contradictory claim at a mismatched revision is unknown, not stale',
      { claim: 'unaddressed', basis: 'assertion-only', revision: 'mismatch-established' },
      'unknown',
    ],
    [
      'rule 1 over 6: a contradictory claim with insufficient evidence is unknown, not missing',
      { claim: 'blocked-or-not-assessed', sufficiency: 'insufficient' },
      'unknown',
    ],
    ['rule 1 over 7: a contradictory claim on a confirmed trusted check is unknown, not observed', { claim: 'unaddressed' }, 'unknown'],
    ['rule 2 over 3: no evidence at a mismatched revision is missing, not stale', { basis: 'none', revision: 'mismatch-established' }, 'missing'],
    ['rule 2 over 4: no evidence at an unknown revision is missing, not unknown', { basis: 'none', revision: 'unknown' }, 'missing'],
    ['rule 2 over 5: no evidence of unknown origin is missing, not unknown', { basis: 'none', provenance: 'unknown' }, 'missing'],
    ['rule 3 over 5: evidence of unknown origin at a mismatched revision is stale, not unknown', { revision: 'mismatch-established', provenance: 'unknown' }, 'stale'],
    ['rule 3 over 6: insufficient evidence at a mismatched revision is stale, not missing', { revision: 'mismatch-established', sufficiency: 'insufficient' }, 'stale'],
    ['rule 4 over 6: insufficient evidence at an unknown revision is unknown, not missing', { revision: 'unknown', sufficiency: 'insufficient' }, 'unknown'],
    ['rule 5 over 6: insufficient evidence of unknown origin is unknown, not missing', { provenance: 'unknown', sufficiency: 'insufficient' }, 'unknown'],
  ];

  for (const [name, changes, expected] of cases) {
    test(name, () => {
      assert.equal(label(changes), expected);
    });
  }
});

describe('summary label over every combination of dimensions', () => {
  const all: EvidenceDimensions[] = [];
  for (const authority of obligationAuthorities)
    for (const claim of claims)
      for (const basis of evidenceBases)
        for (const provenance of provenances)
          for (const revision of revisionApplicabilities)
            for (const sufficiency of sufficiencies)
              all.push({ authority, claim, basis, provenance, revision, sufficiency });

  const labelled = all.map((dimensions) => ({ dimensions, label: summaryLabel(dimensions) }));

  test('covers all 2,880 combinations and always returns a defined label', () => {
    assert.equal(all.length, 5 * 4 * 4 * 3 * 3 * 4);
    for (const { label } of labelled) {
      assert.ok(summaryLabels.includes(label), `not a summary label: ${String(label)}`);
    }
  });

  // Each label, stated as the condition ADR 0004's rules give it, checked in both
  // directions: every state meeting the condition gets the label, and no other
  // state does. Together they pin the label of every combination, so reordering
  // or editing a rule fails here.
  const contradictory = (d: EvidenceDimensions) =>
    (d.claim === 'unaddressed' || d.claim === 'blocked-or-not-assessed') && d.basis !== 'none';
  const isConfirmedTrustedCheck = (d: EvidenceDimensions) =>
    d.basis === 'approved-trusted-check-result' && d.provenance === 'established' && d.sufficiency === 'human-confirmed-in-scope';

  function assertExactly(expected: SummaryLabel, condition: (d: EvidenceDimensions) => boolean): void {
    for (const { dimensions: d, label } of labelled) {
      assert.equal(label === expected, condition(d), `${label}: ${JSON.stringify(d)}`);
    }
  }

  test('observed exactly when a consistent claim rests on a human-confirmed approved trusted check of established origin at the matching revision', () => {
    assertExactly('observed', (d) => !contradictory(d) && d.revision === 'match-established' && isConfirmedTrustedCheck(d));
  });

  test('stale exactly when a consistent claim has evidence at a mismatched revision, whatever its origin or sufficiency', () => {
    assertExactly('stale', (d) => !contradictory(d) && d.basis !== 'none' && d.revision === 'mismatch-established');
  });

  test('missing exactly when there is no evidence, or a consistent claim has evidence of known origin at the matching revision judged insufficient', () => {
    assertExactly(
      'missing',
      (d) =>
        d.basis === 'none' ||
        (!contradictory(d) && d.revision === 'match-established' && d.provenance !== 'unknown' && d.sufficiency === 'insufficient'),
    );
  });

  test('unknown exactly when the state contradicts itself, or evidence not known to be stale has an unknown revision or origin', () => {
    assertExactly(
      'unknown',
      (d) =>
        contradictory(d) ||
        (d.basis !== 'none' && d.revision !== 'mismatch-established' && (d.revision === 'unknown' || d.provenance === 'unknown')),
    );
  });

  test('inferred exactly when a consistent claim has evidence of known origin at the matching revision, not judged insufficient, short of observed', () => {
    assertExactly(
      'inferred',
      (d) =>
        !contradictory(d) &&
        d.basis !== 'none' &&
        d.revision === 'match-established' &&
        d.provenance !== 'unknown' &&
        d.sufficiency !== 'insufficient' &&
        !isConfirmedTrustedCheck(d),
    );
  });

  test('unknown revision never yields observed, inferred, or stale', () => {
    for (const { dimensions: d, label } of labelled.filter((l) => l.dimensions.revision === 'unknown')) {
      assert.ok(label === 'unknown' || label === 'missing', `${label}: ${JSON.stringify(d)}`);
    }
  });

  test('inferred only with evidence at the matching revision, known provenance, and sufficiency not judged insufficient', () => {
    for (const { dimensions: d } of labelled.filter((l) => l.label === 'inferred')) {
      assert.notEqual(d.basis, 'none', JSON.stringify(d));
      assert.equal(d.revision, 'match-established', JSON.stringify(d));
      assert.notEqual(d.provenance, 'unknown', JSON.stringify(d));
      assert.notEqual(d.sufficiency, 'insufficient', JSON.stringify(d));
    }
  });

  test('no evidence is always missing', () => {
    for (const { dimensions: d, label } of labelled.filter((l) => l.dimensions.basis === 'none')) {
      assert.equal(label, 'missing', JSON.stringify(d));
    }
  });

  test('obligation authority never changes the label', () => {
    for (const { dimensions: d, label } of labelled) {
      assert.equal(label, summaryLabel({ ...d, authority: 'approved-requirement' }), JSON.stringify(d));
    }
  });
});
