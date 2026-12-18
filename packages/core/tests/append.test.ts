import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput, CollectionStep } from '../src/input/collected.ts';
import { appendToLedger } from '../src/ledger/append.ts';
import { buildLedger } from '../src/ledger/build.ts';
import { readLedger, serializeLedger } from '../src/ledger/jsonl.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { A, gh, jira, linkedEvidence, mutable, OB_HASH, producer, workedInput } from './input-builder.ts';

// Resuming a ledger (ADR 0008): core rebuilds its state from the entries and
// appends, never recomputing an earlier entry. The CLI tests check every fixture at
// every split point; these pin the refusals and the worked example.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };

/** The input with only some of its steps. */
const part = (input: CollectedInput, from: number, to?: number): CollectedInput => ({ ...input, steps: input.steps.slice(from, to) });
/** The ledger as a file would give it back. */
const reread = (ledger: Ledger) => readLedger(serializeLedger(ledger), { sha256Hex });
const later = (id: string, end: string, found: unknown[]) => ({ kind: 'collection', id, start: `2026-10-12T${end}Z`, end: `2026-10-12T${end}Z`, head: A, found, unreached: [] }) as CollectionStep;

describe('appending gives the same ledger as building at once', () => {
  const all = buildLedger(workedInput(), deps);
  for (const k of [1, 2]) {
    test(`the worked example, split before step ${k}`, () => {
      const first = buildLedger(part(workedInput(), 0, k), deps);
      const appended = appendToLedger(reread(first), part(workedInput(), k), deps);
      assert.equal(serializeLedger({ entries: [...first.entries, ...appended] }), serializeLedger(all));
    });
  }

  /** Builds at once, then in two parts at every split point, and expects the same text each time. */
  const sameAtEverySplit = (input: CollectedInput) => {
    const whole = serializeLedger(buildLedger(input, deps));
    for (let k = 1; k < input.steps.length; k++) {
      const first = buildLedger(part(input, 0, k), deps);
      const governed = input.steps.slice(0, k).reduce((g, st) => (st.kind === 'governance' ? st.governed : g), input.tenant.governed);
      const appended = appendToLedger(reread(first), { ...part(input, k), tenant: { ...input.tenant, governed } }, deps);
      assert.equal(serializeLedger({ entries: [...first.entries, ...appended] }), whole, `split before step ${k}`);
    }
  };

  test('a governance change re-records an actor and a participant: later steps see each as it was at each point', () => {
    // act-8 authorizes before the approval; a governance change then drops act-8 from the roster and makes
    // the agent run log a prompter source. The late run revises rv-1's snapshot, which must use act-8's facts
    // from before the change, and records a new approval, whose independence must use the re-recorded prompter.
    const input = mutable(workedInput());
    input.tenant.governed.roster = [{ actor: 'act-8', human: 'yes', ai: 'no', roles: [] }];
    input.tenant.governed.authorizationRules = [{ id: 'rule-1', via: 'jira-transition:Approved', role: null }];
    input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-8', account: 'user', app: null });
    input.steps[0].found.splice(4, 0, { type: 'participant', id: 'pa-3', role: 'prompter', actor: 'act-7', source: 'agent-run-log', detail: 'run 1', at: gh('09:00:00') });
    input.steps[0].found.push({ type: 'authorization', id: 'au-1', obligation: 'ob-1', actor: 'act-8', via: 'jira-transition:Approved', contentHash: OB_HASH, at: jira('09:00:00') });
    input.steps.splice(1, 0, { kind: 'governance', id: 'gv-1', at: '2026-10-12T10:10:00Z', governed: { ...structuredClone(input.tenant.governed), version: 'test-2', roster: [], prompterSources: ['agent-run-log'] } });
    input.steps[2].found.push({ type: 'review', id: 'rv-2', reviewer: 'act-8', state: 'approved', commit: A, dismisses: null, dismissedBy: null, at: gh('10:25:00') });
    const all = buildLedger(input, deps);
    const kinds = all.entries.map((e) => e.kind);
    assert.ok(kinds.filter((k) => k === 'actor').length > 3 && kinds.filter((k) => k === 'participant').length > 3, 'the change re-records both');
    sameAtEverySplit(input);
  });

  test('a commit found after the merge: assessments stay at the head at merge', () => {
    const input = mutable(workedInput());
    input.steps.push(later('r-2000', '11:00:00', [
      { type: 'commit', sha: 'e'.repeat(40), tree: 'f'.repeat(40), parents: [A], at: producer('09:30:00') },
      { type: 'claim', id: 'cl-9', obligation: 'ob-1', actor: 'act-7', value: 'blocked-or-not-assessed', where: 'pr-comment', at: gh('10:50:00') },
    ]));
    sameAtEverySplit(input);
  });

  test('the late run revises the approval it follows, though the approval was recorded by an earlier call', () => {
    const first = buildLedger(part(workedInput(), 0, 1), deps);
    const appended = appendToLedger(reread(first), part(workedInput(), 1, 2), deps);
    assert.ok(appended.some((e) => e.kind === 'snapshot-revised'));
  });

  test('earlier entries are never rewritten: the result holds only new entries, and the ledger passed in is unchanged', () => {
    const first = buildLedger(part(workedInput(), 0, 2), deps);
    const before = serializeLedger(first);
    const appended = appendToLedger(first, part(workedInput(), 2), deps);
    assert.equal(serializeLedger(first), before);
    assert.equal(appended[0]!.seq, first.entries.length);
    assert.equal(appended[0]!.prev, first.entries.at(-1)!.hash);
  });

  test('appending no steps adds nothing', () => {
    assert.deepEqual(appendToLedger(all, part(workedInput(), 3), deps), []);
  });
});

describe('appendToLedger refuses', () => {
  const first = () => buildLedger(part(workedInput(), 0, 2), deps);
  const rest = () => mutable(part(workedInput(), 2));

  test('a ledger with read errors, naming them', () => {
    const lines = serializeLedger(first()).split('\n');
    lines[3] = lines[3]!.replace('"act-7"', '"act-6"');
    const damaged = readLedger(lines.join('\n'), { sha256Hex });
    assert.ok(damaged.errors.length > 0);
    assert.throws(() => appendToLedger(damaged, rest(), deps), /read errors \(ADR 0008\): line 4: hash-mismatch/);
  });

  test('an entry of another format version', () => {
    const ledger = { entries: first().entries.map((e, i) => (i === 3 ? { ...e, v: 2 } : e)) } as unknown as Ledger;
    assert.throws(() => appendToLedger(ledger, rest(), deps), /format version 2/);
  });

  test("another tenant's ledger, or another change's", () => {
    const tenant = rest();
    tenant.tenant.id = 't2';
    assert.throws(() => appendToLedger(first(), tenant, deps), /tenant t1's, not t2's/);
    const change = rest();
    change.change.number = 43;
    assert.throws(() => appendToLedger(first(), change, deps), /another change/);
  });

  test("governed inputs other than the ledger's in force, unless the steps begin with a governance change", () => {
    const changed = rest();
    changed.tenant.governed.aiApps = [];
    assert.throws(() => appendToLedger(first(), changed, deps), /don't match those the ledger has in force \(test-1, entry 1\); record a governance change first/);
    const relabelled = rest();
    relabelled.tenant.governed.version = 'test-2';
    assert.throws(() => appendToLedger(first(), relabelled, deps), /don't match/);
    const recorded = rest();
    const governed = structuredClone(recorded.tenant.governed);
    recorded.tenant.governed.aiApps = [];
    recorded.steps.unshift({ kind: 'governance', id: 'gv-1', at: '2026-10-12T10:40:30Z', governed: { ...governed, version: 'test-2' } });
    assert.ok(appendToLedger(first(), recorded, deps).some((e) => e.kind === 'governance'));
  });

  test('an item ID the ledger already records', () => {
    const input = rest();
    input.steps.push(later('r-2000', '11:00:00', linkedEvidence('ev-1', A, gh('10:50:00'))));
    assert.throws(() => appendToLedger(first(), input, deps), /duplicate item ev-1/);
  });

  test('a step ID the ledger already records', () => {
    const input = rest();
    input.steps[0].id = 'r-1006';
    assert.throws(() => appendToLedger(first(), input, deps), /duplicate step r-1006/);
  });

  test('a second merge', () => {
    const all = buildLedger(workedInput(), deps);
    const again = mutable(part(workedInput(), 2));
    again.steps[0] = later('r-2000', '11:00:00', [{ ...again.steps[0].found[0], id: 'mg-2' }]);
    assert.throws(() => appendToLedger(all, again, deps), /a second merge/);
  });

  test('a step recorded before the last step in the ledger', () => {
    const input = rest();
    input.steps[0].start = '2026-10-12T10:20:00Z';
    assert.throws(() => appendToLedger(first(), input, deps), /recorded before the previous step/);
  });

  test("a reference to an item the ledger doesn't record; one it records is accepted", () => {
    const missing = rest();
    missing.steps.push(later('r-2000', '11:00:00', [{ type: 'claim', id: 'cl-9', obligation: 'ob-404', actor: 'act-7', value: 'reported-pass', where: 'pr-comment', at: gh('10:50:00') }]));
    assert.throws(() => appendToLedger(first(), missing, deps), /unknown obligation ob-404/);
    const known = rest();
    known.steps.push(later('r-2000', '11:00:00', [{ type: 'claim', id: 'cl-9', obligation: 'ob-1', actor: 'act-7', value: 'reported-pass', where: 'pr-comment', at: gh('10:50:00') }]));
    assert.ok(appendToLedger(first(), known, deps).some((e) => e.kind === 'claim'));
  });
});
