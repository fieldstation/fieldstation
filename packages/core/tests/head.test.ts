import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput, CollectionStep } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { appendToLedger } from '../src/ledger/append.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { TypedEntry } from '../src/ledger/entries.ts';
import { readLedger, serializeLedger } from '../src/ledger/jsonl.ts';
import type { EntryKind, Ledger } from '../src/ledger/ledger.ts';
import { A, BASE, changedPaths, gh, linkedEvidence, mutable, producer, workedInput } from './input-builder.ts';

// The PR's head as each run read it (ADR 0010, The head): the collection entry
// records it, a run that reads another head writes one, and an assessment targets
// the current head before the merge, never whichever commit was recorded last.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const build = (input: CollectedInput) => buildLedger(input, deps);
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const ofKind = <K extends EntryKind>(ledger: Ledger, kind: K) => typed(ledger).filter((e): e is TypedEntry<K> => e.kind === kind);

const B = 'b0b0'.repeat(10);
const D = 'd0d0'.repeat(10);
const commit = (sha: string, parents: string[], hms: string) => ({ type: 'commit', sha, tree: sha.replace(/0/g, '7'), parents, at: producer(hms) });
const run = (id: string, hms: string, head: string | null, found: unknown[] = [], unreached: unknown[] = []) =>
  ({ kind: 'collection', id, start: `2026-10-12T${hms}Z`, end: `2026-10-12T${hms}Z`, head, found, unreached }) as CollectionStep;
/** The worked example before its merge: an open PR whose head is A. */
const open = () => {
  const input = mutable(workedInput());
  input.steps.pop();
  return input;
};

describe('the collection entry records the head (ADR 0010)', () => {
  test("each run's collection entry records the head it read", () => {
    assert.deepEqual(ofKind(build(workedInput()), 'collection').map((e) => e.head), [A, A, A]);
  });

  test('a force-push from A to B and back to A is recorded as A, B, A: a run that finds nothing new but reads another head writes an entry', () => {
    const input = open();
    input.steps.push(run('r-2000', '11:00:00', B, [commit(B, [BASE], '10:55:00')]), run('r-2001', '11:10:00', A), run('r-2002', '11:20:00', A));
    const heads = ofKind(build(input), 'collection').map((e) => [e.run.id, e.head]);
    assert.deepEqual(heads, [['r-1000', A], ['r-1006', A], ['r-2000', B], ['r-2001', A]]);
  });

  test('a run that reads the same head and finds nothing new writes no entry', () => {
    const input = open();
    input.steps.push(run('r-2000', '11:00:00', A));
    assert.equal(ofKind(build(input), 'collection').length, 2);
  });

  test("a run that couldn't read the PR records head null", () => {
    const input = open();
    const gap = { request: 'GET /repos/acme/pay/pulls/42', result: 'error', status: 502, affects: { kind: 'pr' } };
    input.steps.push(run('r-2000', '11:00:00', null, [], [gap]));
    assert.equal(ofKind(build(input), 'collection').at(-1)!.head, null);
  });

  test('appending gives the same ledger as building at once, at every split of A, B, A', () => {
    const input = open();
    input.steps.push(run('r-2000', '11:00:00', B, [commit(B, [BASE], '10:55:00')]), run('r-2001', '11:10:00', A), run('r-2002', '11:20:00', A));
    const whole = serializeLedger(build(input));
    for (let k = 1; k < input.steps.length; k++) {
      const first = build({ ...input, steps: input.steps.slice(0, k) });
      const appended = appendToLedger(readLedger(serializeLedger(first), { sha256Hex }), { ...input, steps: input.steps.slice(k) }, deps);
      assert.equal(serializeLedger({ entries: [...first.entries, ...appended] }), whole, `split before step ${k}`);
    }
  });
});

describe('assessments target the current head (ADR 0010, Assessments follow)', () => {
  const assessed = (ledger: Ledger) => ofKind(ledger, 'assessment').map((e) => e.revision);

  test('before the merge, an assessment is of the current head, not the latest recorded commit', () => {
    // The collector records the head, then the merge base: the merge base is the latest recorded commit.
    const input = open();
    input.steps[0].found.splice(4, 0, commit(BASE, [], '08:00:00'));
    const revisions = assessed(build(input));
    assert.ok(revisions.length > 0);
    assert.deepEqual([...new Set(revisions)], [A]);
  });

  test('after a force-push, the next assessment is of the new head', () => {
    const input = open();
    input.steps.push(run('r-2000', '11:00:00', B, [commit(B, [BASE], '10:55:00'), ...linkedEvidence('ev-9', B, gh('10:58:00'))]));
    assert.equal(assessed(build(input)).at(-1), B);
  });

  test('with the head unknown, no assessment is written', () => {
    const input = open();
    for (const step of input.steps) step.head = null;
    assert.deepEqual(assessed(build(input)), []);
  });

  test("with the head's commit not recorded, no assessment is written", () => {
    const input = open();
    for (const step of input.steps) step.head = D;
    assert.deepEqual(assessed(build(input)), []);
  });

  test('a governance change that changes the state at the head writes an assessment, even when no run follows it', () => {
    // A policy the change brings matches the head's paths, so its obligation is in force at the head from then on.
    const input = open();
    input.steps[0].found.push(changedPaths('cp-1', A));
    const policy = { id: 'refunds', version: 'v1', selector: { paths: ['src/refunds.ts'] }, text: 'A refund change has a rollback plan' };
    input.steps.push({ kind: 'governance', id: 'gov-2', at: '2026-10-12T11:00:00Z', governed: { ...structuredClone(input.tenant.governed), version: 'test-2', policies: [policy] } });
    const ledger = build(input);
    const last = typed(ledger).at(-1)!;
    assert.equal(last.kind, 'assessment');
    assert.equal((last as TypedEntry<'assessment'>).obligation.id, 'policy:refunds');
    assert.equal((last as TypedEntry<'assessment'>).revision, A);
  });

  test('a governance change that changes nothing at the head writes no assessment', () => {
    const input = open();
    input.steps.push({ kind: 'governance', id: 'gov-2', at: '2026-10-12T11:00:00Z', governed: { ...structuredClone(input.tenant.governed), version: 'test-2' } });
    assert.equal(typed(build(input)).at(-1)!.kind, 'governance');
  });

  test('once the merge is recorded, assessments are of the head at merge, whatever head a later run reads', () => {
    const input = mutable(workedInput());
    input.steps.push(run('r-2000', '11:00:00', B, [commit(B, [A], '10:55:00'), ...linkedEvidence('ev-9', B, gh('10:58:00'))]));
    const revisions = assessed(build(input));
    assert.deepEqual([...new Set(revisions)], [A]);
  });
});

describe('the validator checks the head (ADR 0010)', () => {
  const problems = (change: (i: any) => void) => {
    const input = mutable(workedInput());
    change(input);
    const result = validateCollectedInput(input);
    return result.ok ? [] : result.problems;
  };

  test('a head that is null, or a SHA the PR never recorded, is valid', () => {
    assert.deepEqual(problems((i) => { i.steps[0].head = null; i.steps[1].head = D; }), []);
  });

  test('a collection step without a head is rejected', () => {
    assert.match(problems((i) => { delete i.steps[0].head; }).join('\n'), /steps\[0\]\.head: missing/);
  });

  test('an abbreviated head is rejected', () => {
    assert.match(problems((i) => { i.steps[0].head = 'a1b2a1b'; }).join('\n'), /steps\[0\]\.head: "a1b2a1b" isn't a full 40-character SHA/);
  });

  test('a run that finds the merge reads the head merged', () => {
    assert.match(problems((i) => { i.steps[2].head = D; }).join('\n'), /steps\[2\]\.head: a run that finds the merge reads the head merged/);
  });

  test('an operator action has no head', () => {
    assert.match(problems((i) => { i.steps.splice(1, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:10:00Z', head: A, found: [] }); }).join('\n'), /steps\[1\]\.head: unexpected field/);
  });
});
