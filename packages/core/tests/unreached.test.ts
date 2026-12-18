import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput, CollectionStep, Unreached } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { appendToLedger } from '../src/ledger/append.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { TypedEntry } from '../src/ledger/entries.ts';
import { readLedger, serializeLedger } from '../src/ledger/jsonl.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { auditorReport, renderAuditorReport } from '../src/report/auditor-report.ts';
import { A, mutable, workedInput } from './input-builder.ts';

// Sources a run couldn't read (ADR 0009). A collection entry records them, and a run
// writes one whenever its gaps differ from the last entry's, so the latest entry
// states the gaps now. An answer a gap can leave incomplete lists it and never
// reads none.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const reread = (ledger: Ledger) => readLedger(serializeLedger(ledger), { sha256Hex });

const reviews: Unreached = { request: 'GET /repos/acme/pay/pulls/42/reviews', result: 'forbidden', status: 403, affects: { kind: 'reviews' } };
const files: Unreached = { request: 'GET /repos/acme/pay/pulls/42/files', result: 'error', status: 502, affects: { kind: 'changed-paths', sha: A } };
const run = (id: string, hms: string, unreached: Unreached[], found: unknown[] = []) =>
  ({ kind: 'collection', id, start: `2026-10-12T${hms}Z`, end: `2026-10-12T${hms}Z`, head: A, found, unreached }) as CollectionStep;
const withRuns = (...steps: CollectionStep[]): CollectedInput => ({ ...workedInput(), steps: [...workedInput().steps, ...steps] });
const collections = (ledger: Ledger) => (ledger.entries as unknown as TypedEntry[]).filter((e): e is TypedEntry<'collection'> => e.kind === 'collection');

describe('a collection entry records what its run couldn\'t read', () => {
  test('a run that found nothing writes an entry exactly when its gaps differ from the last entry\'s', () => {
    const ledger = buildLedger(withRuns(run('r-2', '11:00:00', [reviews]), run('r-3', '11:10:00', [reviews]), run('r-4', '11:20:00', [])), deps);
    const later = collections(ledger).slice(3);
    assert.deepEqual(
      later.map((e) => [e.run.id, e.unreached.map((u) => u.request)]),
      [
        ['r-2', [reviews.request]],
        ['r-4', []],
      ],
    );
  });

  test('gaps compare as a set: the same sources in another order write nothing', () => {
    const ledger = buildLedger(withRuns(run('r-2', '11:00:00', [reviews, files]), run('r-3', '11:10:00', [files, reviews])), deps);
    assert.deepEqual(collections(ledger).slice(3).map((e) => e.run.id), ['r-2']);
  });

  test('resuming keeps the latest gaps: appending at every split point gives the same ledger', () => {
    const input = withRuns(run('r-2', '11:00:00', [reviews]), run('r-3', '11:10:00', [reviews]), run('r-4', '11:20:00', []), run('r-5', '11:30:00', []));
    const whole = serializeLedger(buildLedger(input, deps));
    for (let k = 1; k < input.steps.length; k++) {
      const first = buildLedger({ ...input, steps: input.steps.slice(0, k) }, deps);
      const appended = appendToLedger(reread(first), { ...input, steps: input.steps.slice(k) }, deps);
      assert.equal(serializeLedger({ entries: [...first.entries, ...appended] }), whole, `split before step ${k}`);
    }
  });
});

describe('a gap is shown wherever it can leave an answer incomplete', () => {
  /** The worked example with its approval unread: the first run couldn't read the reviews, and nor could the one that found the merge. */
  const unreadReviews = () => {
    const input = mutable(workedInput());
    input.steps[0].found = input.steps[0].found.filter((i: { type: string }) => i.type !== 'review');
    input.steps[0].unreached = [reviews];
    input.steps[2].unreached = [reviews];
    return input as CollectedInput;
  };

  test('unreadable reviews: question 3 lists the evidence with the gap at its top, never none, and question 4 lists them', () => {
    const report = auditorReport(buildLedger(unreadReviews(), deps));
    const q3 = report.answers.evidenceAtApproval;
    assert.ok(q3.status === 'stated' && q3.facts.approvals.length === 0, q3.status);
    assert.deepEqual(report.gaps.evidenceAtApproval.map((g) => g.request), [reviews.request]);
    assert.deepEqual(report.gaps.approvals.map((g) => g.request), [reviews.request]);
    assert.deepEqual(report.gaps.required, []);
    assert.ok(report.notices.some((n) => n.id === 'unreached-sources'));
  });

  test('an unreadable commit reaches every answer: the reviews, changed paths, and merge that name it go unrecorded', () => {
    const input = mutable(workedInput());
    input.steps[2].unreached = [{ request: `GET /repos/acme/pay/commits/${A}`, result: 'forbidden', status: 403, affects: { kind: 'commit', sha: A } }];
    const report = auditorReport(buildLedger(input as CollectedInput, deps));
    for (const [q, gaps] of Object.entries(report.gaps)) assert.equal(gaps.length, 1, q);
  });

  test("an unreadable merge reaches every answer: the merge it leaves out carries the revision merged and the state at merge", () => {
    const input = mutable(workedInput());
    input.steps[2].unreached = [{ request: `GET /repos/acme/pay/compare/${A}...${A}`, result: 'error', status: 502, affects: { kind: 'merge' } }];
    const report = auditorReport(buildLedger(input as CollectedInput, deps));
    for (const [q, gaps] of Object.entries(report.gaps)) assert.equal(gaps.length, 1, q);
    assert.match(renderAuditorReport(report), /the PR's merge/);
  });

  test('a later run that reads every source clears the gaps: no notice, and question 3 lists no gap', () => {
    const input = unreadReviews();
    const report = auditorReport(buildLedger({ ...input, steps: [...input.steps, run('r-2', '11:00:00', [])] }, deps));
    assert.equal(report.answers.evidenceAtApproval.status, 'stated');
    assert.deepEqual(Object.values(report.gaps).flat(), []);
    assert.ok(!report.notices.some((n) => n.id === 'unreached-sources'));
  });
});

describe('the validator checks each unreached source', () => {
  const problems = (gap: unknown, kind: 'collection' | 'operator' = 'collection') => {
    const input = mutable(workedInput());
    const step = kind === 'collection' ? run('r-2', '11:00:00', [gap as Unreached]) : { kind: 'operator', runBy: 'person', id: 'op-9', at: '2026-10-12T11:00:00Z', found: [], unreached: [gap] };
    input.steps.push(step);
    const checked = validateCollectedInput(input as CollectedInput);
    return checked.ok ? [] : checked.problems;
  };
  const cases: [string, unknown, RegExp][] = [
    ['a request other than GET', { ...reviews, request: 'POST /graphql' }, /isn't a GET request/],
    ['an unknown result', { ...reviews, result: 'timeout' }, /result: "timeout" is not one of/],
    ['a status that is no HTTP status', { ...reviews, status: 42 }, /status: expected an HTTP status/],
    ['evidence with no commit', { ...reviews, affects: { kind: 'evidence' } }, /affects\.sha: missing/],
    ['reviews with a commit', { ...reviews, affects: { kind: 'reviews', sha: A } }, /affects\.sha: unexpected field/],
    ['the merge with a commit', { ...reviews, affects: { kind: 'merge', sha: A } }, /affects\.sha: unexpected field/],
    ['a short SHA', { ...files, affects: { kind: 'changed-paths', sha: 'a1b2' } }, /isn't a full 40-character SHA/],
  ];
  for (const [name, gap, want] of cases) test(`refuses ${name}`, () => assert.match(problems(gap).join('\n'), want));

  test('refuses the same request listed twice in one run', () => {
    const input = mutable(workedInput());
    input.steps.push(run('r-2', '11:00:00', [reviews, { ...reviews, status: 401 }]));
    const checked = validateCollectedInput(input as CollectedInput);
    assert.match(checked.ok ? '' : checked.problems.join('\n'), /listed twice/);
  });

  test("refuses unreached sources on an operator action: only a collection run reads sources", () => {
    assert.match(problems(reviews, 'operator').join('\n'), /unreached: unexpected field/);
  });

  test('accepts each kind of source', () => {
    for (const affects of [{ kind: 'pr' }, { kind: 'reviews' }, { kind: 'participants' }, { kind: 'merge' }, { kind: 'evidence', sha: A }, { kind: 'changed-paths', sha: A }, { kind: 'commit', sha: A }]) {
      assert.deepEqual(problems({ ...reviews, request: `GET /x/${affects.kind}`, status: null, affects }), [], affects.kind);
    }
  });
});
