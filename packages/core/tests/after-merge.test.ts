import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { EvidenceSnapshot, SupportedDimensions, TypedEntry } from '../src/ledger/entries.ts';
import type { EntryKind, Ledger } from '../src/ledger/ledger.ts';
import { auditorReport, type ApprovalsFacts, type AuditorReport, type ChangedFacts, type EvidenceAtApprovalFacts, type RequiredFacts, type UnresolvedFacts } from '../src/report/auditor-report.ts';
import { A, C, gh, jira, linkedEvidence, mutable, OB_HASH, pb, workedInput } from './input-builder.ts';

// ADR 0008: the ledger after the merge. Nothing collected is refused because it
// came after the merge; the `merge` entry carries a snapshot of the state at merge,
// revised by late collection and never by later items; approvals stand at merge by
// source time; questions 2 and 5 answer from the merge's latest snapshot, and
// question 5 lists what came after the merge.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const build = (input: CollectedInput) => buildLedger(input, deps);
const report = (input: CollectedInput) => auditorReport(build(input));

const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const ofKind = <K extends EntryKind>(ledger: Ledger, kind: K) => typed(ledger).filter((e): e is TypedEntry<K> => e.kind === kind);
const ids = (xs: readonly { id: string }[]) => xs.map((x) => x.id).sort();
const values = (d: SupportedDimensions) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.value])) as Record<keyof SupportedDimensions, string>;
const mergeOf = (ledger: Ledger) => ofKind(ledger, 'merge')[0]!;
const mergeRevisions = (ledger: Ledger) => ofKind(ledger, 'snapshot-revised').filter((e) => e.of.id === 'mg-1');
const latestAtMerge = (ledger: Ledger): EvidenceSnapshot => mergeRevisions(ledger).at(-1)?.snapshot ?? mergeOf(ledger).snapshot;
const dims = (s: EvidenceSnapshot, obligation = 'ob-1') => values(s.obligations.find((o) => o.obligation.id === obligation)!.dimensions);

type Facts = { changed: ChangedFacts; required: RequiredFacts; evidenceAtApproval: EvidenceAtApprovalFacts; approvals: ApprovalsFacts; unresolved: UnresolvedFacts };
const stated = <K extends keyof Facts>(r: AuditorReport, key: K): Facts[K] => {
  const a = r.answers[key];
  assert.equal(a.status, 'stated', `${key} is ${a.status}: ${a.status === 'stated' ? '' : a.reason}`);
  return (a as unknown as { facts: Facts[K] }).facts;
};
const approvalOf = (r: AuditorReport, review: string) => stated(r, 'approvals').approvals.find((a) => a.review === review)!;
const flags = (r: AuditorReport) => r.flags.map((f) => `${f.id}:${f.state}:${f.review ?? '-'}`).sort();

/** A later collection run, after the merge was recorded at 10:41:03. */
const laterRun = (id: string, end: string, found: unknown[]) => ({ kind: 'collection', id, start: `2026-10-12T${end}Z`, end: `2026-10-12T${end}Z`, head: A, found, unreached: [] });
const operator = (id: string, at: string, found: unknown[]) => ({ kind: 'operator', runBy: 'person', id, at: `2026-10-12T${at}Z`, found });
const review = (id: string, reviewer: string | null, state: string, at: string, extra: Record<string, unknown> = {}) => ({
  type: 'review',
  id,
  reviewer,
  state,
  commit: state === 'dismissed' ? null : A,
  dismisses: null,
  dismissedBy: null,
  at: gh(at),
  ...extra,
});

/** The worked example with act-8 a rostered, independent human (act-7, the author, is the governed prompter). */
function governedInput(): any {
  const input = mutable(workedInput());
  input.tenant.governed.roster = [
    { actor: 'act-7', human: 'yes', ai: 'no', roles: [] },
    { actor: 'act-8', human: 'yes', ai: 'no', roles: [] },
  ];
  input.tenant.governed.prompterSources = ['agent-run-log'];
  input.tenant.governed.authorizationRules = [{ id: 'rule-1', via: 'jira-transition:Approved', role: null }];
  input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-8', account: 'user', app: null });
  input.steps[0].found.splice(4, 0, { type: 'participant', id: 'pa-3', role: 'prompter', actor: 'act-7', source: 'agent-run-log', detail: 'run 1', at: gh('09:00:00') });
  return input;
}
/** A failing check run on the head, linked to ob-1. */
const failingEvidence = (id: string, at: ReturnType<typeof gh>) => linkedEvidence(id, A, at).map((i) => (i.type === 'evidence' ? { ...i, outcome: 'failure' as const } : i));
const authorization = (id: string, at: ReturnType<typeof jira>) => ({ type: 'authorization', id, obligation: 'ob-1', actor: 'act-8', via: 'jira-transition:Approved', contentHash: OB_HASH, at });

describe('the merge snapshot (ADR 0008)', () => {
  test('the merge entry carries a snapshot of the head at merge, from the items that existed before it', () => {
    const s = mergeOf(build(workedInput())).snapshot;
    assert.deepEqual([s.revision, s.skewToleranceSeconds], [A, 300]);
    assert.deepEqual(ids(s.existed), ['cl-1', 'ev-1', 'ev-2', 'lk-1', 'lk-ev-1-ob-1', 'lk-ev-2-ob-1']);
    assert.deepEqual(ids(s.timingUnknown), []);
    assert.deepEqual(dims(s), { authority: 'unknown', claim: 'reported-pass', basis: 'artifact-with-claim', provenance: 'established', revision: 'match-established', sufficiency: 'unknown' });
  });

  test("an item in the merge's own run whose time is after the merge never enters the snapshot, though the assessment counts it", () => {
    const input = mutable(workedInput());
    input.steps[2].found.unshift(...failingEvidence('ev-3', gh('10:40:30')));
    const ledger = build(input);
    assert.ok(mergeOf(ledger).seq > typed(ledger).findIndex((e) => 'id' in e && e.id === 'ev-3'));
    assert.ok(!mergeOf(ledger).snapshot.existed.some((i) => i.id === 'ev-3'));
    assert.equal(dims(mergeOf(ledger).snapshot).claim, 'reported-pass');
    assert.equal(values(ofKind(ledger, 'assessment').at(-1)!.dimensions).claim, 'reported-failure');
  });

  test('an item whose timing against the merge is unknown is listed, never counted', () => {
    const input = mutable(workedInput());
    input.steps[2].found.unshift(...linkedEvidence('ev-3', A, gh('10:40:00')));
    const s = mergeOf(build(input)).snapshot;
    assert.deepEqual(ids(s.timingUnknown), ['ev-3', 'lk-ev-3-ob-1']);
    assert.ok(!s.existed.some((i) => i.id === 'ev-3'));
  });

  test('items after the merge are recorded, in the merge run and in later runs', () => {
    const input = mutable(workedInput());
    input.steps[2].found.push({ type: 'claim', id: 'cl-9', obligation: 'ob-1', actor: 'act-7', value: 'reported-pass', where: 'pr-comment', at: gh('10:40:30') });
    input.steps.push(laterRun('r-2000', '11:00:00', linkedEvidence('ev-9', A, gh('10:50:00'))));
    const ledger = build(input);
    // Within a run, the merge is recorded after the run's other items, whatever their source time.
    const recorded = typed(ledger).filter((e) => 'id' in e).map((e) => (e as { id: string }).id);
    assert.ok(['cl-9', 'ev-9', 'lk-ev-9-ob-1'].every((id) => recorded.includes(id)));
    assert.ok(!mergeOf(ledger).snapshot.existed.some((i) => i.id === 'cl-9'));
    const afterEntry = typed(ledger).filter((e) => e.seq > mergeOf(ledger).seq && 'id' in e).map((e) => (e as { id: string }).id);
    assert.deepEqual(afterEntry, ['ev-9', 'lk-ev-9-ob-1']);
  });

  test('a later run that finds an item that existed before the merge revises the merge snapshot; the original stays', () => {
    const input = mutable(workedInput());
    input.steps.push(laterRun('r-2000', '11:00:00', linkedEvidence('ev-4', A, gh('10:30:00'))));
    const ledger = build(input);
    assert.equal(mergeRevisions(ledger).length, 1);
    assert.deepEqual(mergeRevisions(ledger)[0]!.of, { id: 'mg-1', ref: { seq: mergeOf(ledger).seq, hash: mergeOf(ledger).hash } });
    assert.ok(latestAtMerge(ledger).existed.some((i) => i.id === 'ev-4'));
    assert.ok(!mergeOf(ledger).snapshot.existed.some((i) => i.id === 'ev-4'));
    // 10:30 is after the approval at 09:55, so only the merge is revised.
    assert.equal(ofKind(ledger, 'snapshot-revised').filter((e) => e.of.id === 'rv-1').length, 1);
  });

  test("late collection that existed before an approval and the merge revises both snapshots", () => {
    const input = mutable(workedInput());
    input.steps.push(laterRun('r-2000', '11:00:00', linkedEvidence('ev-4', A, gh('09:50:00'))));
    const ledger = build(input);
    const lastRun = ofKind(ledger, 'snapshot-revised').filter((e) => e.seq > mergeOf(ledger).seq);
    assert.deepEqual(lastRun.map((e) => e.of.id).sort(), ['mg-1', 'rv-1']);
  });

  test('a later run that finds only items after the merge revises nothing', () => {
    const input = mutable(workedInput());
    input.steps.push(laterRun('r-2000', '11:00:00', linkedEvidence('ev-9', A, gh('10:50:00'))));
    assert.equal(mergeRevisions(build(input)).length, 0);
  });

  test("a retraction after the merge doesn't reach back into the merge snapshot", () => {
    const input = mutable(workedInput());
    input.steps.push(operator('op-9', '11:00:00', [{ type: 'correction', id: 'co-1', corrects: 'cl-1', action: 'retract', actor: 'act-7', reason: 'Wrong claim.', at: pb('11:00:00') }]));
    const ledger = build(input);
    assert.equal(dims(latestAtMerge(ledger)).claim, 'reported-pass');
    assert.ok(latestAtMerge(ledger).existed.some((i) => i.id === 'cl-1'));
  });

  test('a participant recorded after the merge entry never changes the merge snapshot, even in a revised one', () => {
    const input = governedInput();
    input.steps[0].found.push(authorization('au-1', jira('09:00:00')));
    // A later run finds that act-8 also prompted the agent, and evidence from before the merge.
    input.steps.push(laterRun('r-2000', '11:00:00', [
      { type: 'participant', id: 'pa-9', role: 'prompter', actor: 'act-8', source: 'agent-run-log', detail: 'run 2', at: gh('09:10:00') },
      ...linkedEvidence('ev-4', A, gh('10:30:00')),
    ]));
    const ledger = build(input);
    assert.equal(mergeRevisions(ledger).length, 1);
    assert.equal(dims(latestAtMerge(ledger)).authority, 'approved-requirement');
    assert.equal(values(ofKind(ledger, 'assessment').at(-1)!.dimensions).authority, 'unknown');
    // Question 2 lists the authorization's conditions as the merge snapshot saw them, so the two agree.
    const o = stated(auditorReport(ledger), 'required').obligations[0]!;
    assert.deepEqual([o.authority.value, o.authorizations.map((a) => [a.id, a.unmet, a.independence.value])], ['approved-requirement', [['au-1', [], 'independent']]]);
  });
});

describe('approvals that stand at merge, by source time (ADR 0008)', () => {
  test('an approval established as before the merge stands; one after it never does', () => {
    const before = governedInput();
    before.steps[2].found.unshift(review('rv-2', 'act-8', 'approved', '10:39:59'));
    assert.deepEqual([approvalOf(report(before), 'rv-2').stands, approvalOf(report(before), 'rv-2').notStandingBecause], [true, null]);
    const after = governedInput();
    after.steps[2].found.push(review('rv-2', 'act-8', 'approved', '10:40:01'));
    assert.deepEqual([approvalOf(report(after), 'rv-2').stands, approvalOf(report(after), 'rv-2').notStandingBecause], [false, { state: 'not-before-merge', timing: 'after' }]);
  });

  test("an approval at the merge's own second is timing unknown against it, and doesn't stand", () => {
    const input = governedInput();
    input.steps[2].found.push(review('rv-2', 'act-8', 'approved', '10:40:00'));
    assert.deepEqual(approvalOf(report(input), 'rv-2').notStandingBecause, { state: 'not-before-merge', timing: 'timing-unknown' });
  });

  test("an approval after the merge raises nothing and clears nothing", () => {
    const input = governedInput();
    input.steps.push(laterRun('r-2000', '11:00:00', [review('rv-2', 'act-8', 'approved', '10:50:00')]));
    assert.deepEqual(flags(report(input)), flags(report(governedInput())));
  });

  test("a dismissal established as after the merge doesn't withdraw the approval; it is shown as after the merge", () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    input.steps.push(laterRun('r-2000', '11:00:00', [review('rv-3', 'act-8', 'dismissed', '10:50:00', { dismisses: 'rv-2', dismissedBy: 'act-7' })]));
    const a = approvalOf(report(input), 'rv-2');
    assert.deepEqual([a.stands, a.notStandingBecause, a.withdrawnAfterMerge], [true, null, { state: 'dismissed', by: 'rv-3' }]);
  });

  test('a dismissal whose timing against the merge is unknown withdraws the approval', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    input.steps[2].found.push(review('rv-3', 'act-8', 'dismissed', '10:40:00', { dismisses: 'rv-2', dismissedBy: 'act-7' }));
    const a = approvalOf(report(input), 'rv-2');
    assert.deepEqual([a.stands, a.notStandingBecause, a.withdrawnAfterMerge], [false, { state: 'dismissed', by: 'rv-3' }, null]);
  });

  test("a replacing review after the merge doesn't withdraw the approval; one at the merge's second does", () => {
    const after = governedInput();
    after.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    after.steps[2].found.push(review('rv-3', 'act-8', 'changes-requested', '10:40:01'));
    const a = approvalOf(report(after), 'rv-2');
    assert.deepEqual([a.stands, a.withdrawnAfterMerge], [true, { state: 'replaced', by: 'rv-3' }]);
    const same = governedInput();
    same.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    same.steps[2].found.push(review('rv-3', 'act-8', 'changes-requested', '10:40:00'));
    assert.deepEqual(approvalOf(report(same), 'rv-2').notStandingBecause, { state: 'replaced', by: 'rv-3' });
  });

  // Rules applied in order: not before the merge, then dismissed, then replaced.
  test('not-before-merge comes before dismissed when both match', () => {
    const input = governedInput();
    input.steps[2].found.push(review('rv-2', 'act-8', 'approved', '10:40:00'), review('rv-3', 'act-8', 'dismissed', '10:40:00', { dismisses: 'rv-2', dismissedBy: 'act-7' }));
    assert.deepEqual(approvalOf(report(input), 'rv-2').notStandingBecause, { state: 'not-before-merge', timing: 'timing-unknown' });
  });

  test('not-before-merge comes before replaced when both match', () => {
    const input = governedInput();
    input.steps[2].found.push(review('rv-2', 'act-8', 'approved', '10:40:00'), review('rv-3', 'act-8', 'changes-requested', '10:40:00'));
    assert.deepEqual(approvalOf(report(input), 'rv-2').notStandingBecause, { state: 'not-before-merge', timing: 'timing-unknown' });
  });

  test('dismissed comes before replaced when both match', () => {
    const input = governedInput();
    input.steps[0].found.push(
      review('rv-2', 'act-8', 'approved', '09:56:00'),
      review('rv-3', 'act-8', 'changes-requested', '09:57:00'),
      review('rv-4', 'act-8', 'dismissed', '09:58:00', { dismisses: 'rv-2', dismissedBy: 'act-7' }),
    );
    assert.deepEqual(approvalOf(report(input), 'rv-2').notStandingBecause, { state: 'dismissed', by: 'rv-4' });
  });

  test('question 3 marks an approval that is not before the merge', () => {
    const input = governedInput();
    input.steps[2].found.push(review('rv-2', 'act-8', 'approved', '10:45:00'));
    const q3 = stated(report(input), 'evidenceAtApproval').approvals;
    assert.deepEqual(q3.map((a) => [a.review, a.atMerge]), [['rv-1', 'existed'], ['rv-2', 'after']]);
  });
});

describe('questions 1, 2, and 5 at merge (ADR 0008)', () => {
  test('failing evidence after the merge changes neither question 5 nor the flags, and is listed after the merge', () => {
    const input = mutable(workedInput());
    input.steps.push(laterRun('r-2000', '11:00:00', failingEvidence('ev-9', gh('10:50:00'))));
    const r = report(input);
    const q5 = stated(r, 'unresolved');
    assert.equal(q5.obligations[0]!.dimensions.claim, 'reported-pass');
    assert.deepEqual(q5.afterMerge.map((i) => [i.id, i.kind, i.timing]), [['ev-9', 'evidence', 'after'], ['lk-ev-9-ob-1', 'link', 'after']]);
    assert.deepEqual(flags(r), flags(report(workedInput())));
  });

  test('evidence on the landed commit is split at the merge', () => {
    const input = mutable(workedInput());
    input.steps.push(laterRun('r-2000', '11:00:00', linkedEvidence('ev-9', C, gh('10:50:00'))));
    const landed = stated(report(input), 'changed').landed;
    assert.deepEqual([ids(landed.evidenceRanOn.atMerge), ids(landed.evidenceRanOn.notAtMerge)], [[], ['ev-9']]);
    const before = mutable(workedInput());
    before.steps[2].found.unshift(...linkedEvidence('ev-8', C, gh('10:39:00')));
    assert.deepEqual(ids(stated(report(before), 'changed').landed.evidenceRanOn.atMerge), ['ev-8']);
  });

  test('a risk acceptance before the merge answers who accepted the risk; one after it is shown with its time', () => {
    const risk = (at: string) => operator(`op-${at}`, at, [{ type: 'risk-accepted', id: 'rk-1', obligation: 'ob-1', actor: 'act-7', scope: 's', reason: 'r', at: pb(at) }]);
    const before = mutable(workedInput());
    before.steps.splice(2, 0, risk('10:31:00'));
    const b = stated(report(before), 'unresolved').obligations[0]!;
    assert.deepEqual([b.riskAccepted.map((r) => r.id), b.riskAcceptedAfterMerge], [['rk-1'], []]);
    const after = mutable(workedInput());
    after.steps.push(risk('10:50:00'));
    const a = stated(report(after), 'unresolved').obligations[0]!;
    assert.deepEqual([a.riskAccepted, a.riskAcceptedAfterMerge.map((x) => [x.id, x.timing])], [[], [['rk-1', 'after']]]);
  });

  test('a retraction after the merge leaves the item counted at merge, and the list names what it retracts', () => {
    const input = mutable(workedInput());
    input.steps.splice(2, 0, operator('op-1', '10:31:00', [{ type: 'risk-accepted', id: 'rk-1', obligation: 'ob-1', actor: 'act-7', scope: 's', reason: 'r', at: pb('10:31:00') }]));
    input.steps.push(operator('op-2', '10:50:00', [{ type: 'correction', id: 'co-1', corrects: 'rk-1', action: 'retract', actor: 'act-7', reason: 'Not mine to accept.', at: pb('10:50:00') }]));
    const q5 = stated(report(input), 'unresolved');
    assert.deepEqual(q5.obligations[0]!.riskAccepted.map((r) => r.id), ['rk-1']);
    assert.deepEqual(q5.afterMerge.find((i) => i.id === 'co-1')?.retracts, { id: 'rk-1', countedAtMerge: true, reason: 'Not mine to accept.' });
    assert.deepEqual(q5.retractions, []);
  });

  test('a retraction before the merge, with no approval: question 3 lists it on its link, and question 5 states it and who made it (ADR 0011, ADR 0014)', () => {
    const input = mutable(workedInput());
    input.steps[0].found = input.steps[0].found.filter((i: { type: string }) => i.type !== 'review');
    const retract = (id: string, at: string) => ({ type: 'correction', id, corrects: 'lk-ev-1-ob-1', action: 'retract', actor: 'act-7', reason: 'Wrong criterion.', at: pb(at) });
    input.steps.splice(2, 0, operator('op-1', '10:31:00', [retract('co-1', '10:31:00')]));
    const r = report(input);
    const q3 = stated(r, 'evidenceAtApproval');
    assert.deepEqual(q3.approvals, []);
    assert.equal(q3.evidence.flatMap((e) => e.links).find((l) => l.id === 'lk-ev-1-ob-1')?.retracted?.id, 'co-1');
    const q5 = stated(r, 'unresolved');
    assert.deepEqual(q5.retractions.map((x) => [x.id, x.retracts, x.timing, x.actor, x.reason]), [['co-1', 'lk-ev-1-ob-1', 'existed', 'act-7', 'Wrong criterion.']]);
    assert.equal(q5.retractions[0]!.actorFacts?.independence.value, 'not-independent', 'act-7 is the author');
    assert.equal(q5.afterMerge.some((i) => i.id === 'co-1'), false);
    // Within the skew tolerance of the merge, it is listed with its timing unknown, and the state at merge doesn't hold it.
    const close = mutable(workedInput());
    close.steps.splice(2, 0, operator('op-1', '10:38:00', [retract('co-1', '10:38:00')]));
    assert.deepEqual(stated(report(close), 'unresolved').retractions.map((x) => [x.id, x.timing]), [['co-1', 'timing-unknown']]);
  });

  test('an authorization after the merge leaves authority at merge unknown, and is listed as not before the merge', () => {
    const after = governedInput();
    after.steps.push(laterRun('r-2000', '11:00:00', [authorization('au-1', jira('10:50:00'))]));
    const o = stated(report(after), 'required').obligations[0]!;
    assert.deepEqual([o.authority.value, o.authorizations.map((a) => [a.id, a.unmet])], ['unknown', [['au-1', ['not-before-merge']]]]);
    const before = governedInput();
    before.steps[0].found.push(authorization('au-1', jira('09:00:00')));
    const b = stated(report(before), 'required').obligations[0]!;
    assert.deepEqual([b.authority.value, b.authorizations.map((a) => [a.id, a.unmet])], ['approved-requirement', [['au-1', []]]]);
  });

  test('a new version of the criterion after the merge: questions 2 and 5 keep the version at merge, and list the new one after it', () => {
    const input = mutable(workedInput());
    input.steps.push(laterRun('r-2000', '11:00:00', [{
      type: 'obligation',
      id: 'ob-1b',
      source: { system: 'jira', key: 'PAY-17', part: 'criterion 2', contentHash: '6f6f'.repeat(16) },
      text: 'Refunds over the limit need two approvers.',
      link: 'lk-1',
      supersedes: 'ob-1',
      parent: null,
      splitBy: null,
      at: jira('10:50:00'),
    }]));
    const r = report(input);
    assert.deepEqual(stated(r, 'required').obligations.map((o) => o.id), ['ob-1']);
    assert.deepEqual(stated(r, 'unresolved').obligations.map((o) => o.obligation), ['ob-1']);
    assert.deepEqual(stated(r, 'unresolved').afterMerge.map((i) => [i.id, i.kind]), [['ob-1b', 'obligation']]);
  });

  test('late collection: question 5 marks what was collected after the merge was recorded and cites the revision', () => {
    const input = mutable(workedInput());
    input.steps.push(laterRun('r-2000', '11:00:00', linkedEvidence('ev-4', A, gh('10:30:00'))));
    const ledger = build(input);
    const atMerge = stated(auditorReport(ledger), 'unresolved').atMerge;
    assert.deepEqual(ids(atMerge.collectedAfterMerge), ['ev-4', 'lk-ev-4-ob-1']);
    assert.deepEqual(atMerge.revisedBy, [{ seq: mergeRevisions(ledger)[0]!.seq, hash: mergeRevisions(ledger)[0]!.hash }]);
  });

  test('every claim, piece of evidence, link, and judgment is in exactly one of: existed at merge, timing unknown, after the merge', () => {
    const input = mutable(workedInput());
    const unknownTime = { basis: 'unknown' } as never;
    input.steps[2].found.unshift(...linkedEvidence('ev-3', A, gh('10:40:00')), ...linkedEvidence('ev-5', A, gh('10:40:30')));
    // ev-6 comes with something that existed before the merge, so the revised snapshot lists it; ev-7 comes alone.
    input.steps.push(laterRun('r-2000', '11:00:00', [...linkedEvidence('ev-4', A, gh('10:30:00')), ...linkedEvidence('ev-6', A, unknownTime), ...linkedEvidence('ev-9', A, gh('10:50:00'))]));
    input.steps.push(laterRun('r-2001', '11:10:00', linkedEvidence('ev-7', A, unknownTime)));
    const ledger = build(input);
    const q5 = stated(auditorReport(ledger), 'unresolved');
    const items = typed(ledger).filter((e) => ['authorization', 'claim', 'evidence', 'link', 'sufficiency', 'risk-accepted', 'correction'].includes(e.kind)).map((e) => (e as { id: string }).id);
    const places = [ids(q5.atMerge.existed), ids(q5.atMerge.timingUnknown), ids(q5.afterMerge)];
    for (const id of items) assert.equal(places.filter((p) => p.includes(id)).length, 1, `${id} is in ${places.filter((p) => p.includes(id)).length} places`);
    assert.deepEqual(places[1], ['ev-3', 'ev-6', 'lk-ev-3-ob-1', 'lk-ev-6-ob-1']);
    assert.deepEqual(places[2], ['ev-5', 'ev-7', 'ev-9', 'lk-ev-5-ob-1', 'lk-ev-7-ob-1', 'lk-ev-9-ob-1']);
    assert.deepEqual(q5.afterMerge.filter((i) => i.kind === 'evidence').map((i) => [i.id, i.timing]), [['ev-5', 'after'], ['ev-9', 'after'], ['ev-7', 'timing-unknown']]);
  });

  test("question 5 is none only when no obligation applied at merge, the merge's snapshot lists no retraction, and nothing came after it", () => {
    const none = mutable(workedInput());
    none.steps[0].found = none.steps[0].found.filter((i: any) => !['lk-1', 'ob-1', 'cl-1'].includes(i.id));
    none.steps[1].found = [];
    assert.equal(report(none).answers.unresolved.status, 'none');
    const later = mutable(none);
    later.steps.push(laterRun('r-2000', '11:00:00', [{ type: 'claim', id: 'cl-9', obligation: null, actor: 'act-7', value: 'reported-pass', where: 'pr-comment', at: gh('10:50:00') }]));
    const q5 = stated(report(later), 'unresolved');
    assert.deepEqual([q5.obligations, q5.afterMerge.map((i) => i.id)], [[], ['cl-9']]);
    // A retraction before the merge is stated even with no obligation: ADR 0011's acts are never left out.
    const retracted = mutable(none);
    retracted.steps[1].found = linkedEvidence('ev-1', A, gh('10:20:00')).filter((i: any) => i.type === 'evidence');
    retracted.steps.splice(2, 0, operator('op-1', '10:31:00', [{ type: 'correction', id: 'co-1', corrects: 'ev-1', action: 'retract', actor: 'act-7', reason: 'r', at: pb('10:31:00') }]));
    const q5r = stated(report(retracted), 'unresolved');
    assert.deepEqual([q5r.obligations, q5r.retractions.map((x) => x.id), q5r.afterMerge], [[], ['co-1'], []]);
  });
});
