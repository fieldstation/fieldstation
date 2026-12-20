import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import { claims, evidenceBases, obligationAuthorities, provenances, revisionApplicabilities, sufficiencies, type EvidenceDimensions } from '../src/evidence/dimensions.ts';
import type { CollectedInput } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import { readLedger, serializeLedger } from '../src/ledger/jsonl.ts';
import {
  auditorReport,
  renderAuditorReport,
  type ApprovalsFacts,
  type AuditorReport,
  type ChangedFacts,
  type EvidenceAtApprovalFacts,
  type RequiredFacts,
  type UnresolvedFacts,
} from '../src/report/auditor-report.ts';
import { unresolvedDimensions } from '../src/report/resolved.ts';
import { terms } from '../src/report/terms.ts';
import { summaryLabels } from '../src/evidence/summary-label.ts';
import { flagIds } from '../src/report/auditor-report.ts';
import { A, BASE, C, evidenceLink, gh, linkedEvidence, mutable, pb, pullRequest, status, workedInput } from './input-builder.ts';

// The auditor report from the ledger alone (AGENTS.md, ADR 0003, ADR 0005). The
// end-to-end contract tests in packages/cli check every fixture against the
// oracle; these pin the rules one at a time, including cases no fixture reaches.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const report = (input: CollectedInput) => auditorReport(buildLedger(input, deps));

type Facts = { changed: ChangedFacts; required: RequiredFacts; evidenceAtApproval: EvidenceAtApprovalFacts; approvals: ApprovalsFacts; unresolved: UnresolvedFacts };
const stated = <K extends keyof Facts>(r: AuditorReport, key: K): Facts[K] => {
  const a = r.answers[key];
  assert.equal(a.status, 'stated', `${key} is ${a.status}`);
  return (a as unknown as { facts: Facts[K] }).facts;
};
const flags = (r: AuditorReport) => r.flags.map((f) => `${f.id}:${f.state}:${f.review ?? '-'}`).sort();
const approvalOf = (r: AuditorReport, review: string) => stated(r, 'approvals').approvals.find((a) => a.review === review)!;

/** A human roster for act-7 and act-8, a governed prompter (act-7, the author), and a second reviewer act-8. */
function governedInput(): any {
  const input = mutable(workedInput());
  input.tenant.governed.roster = [
    { actor: 'act-7', human: 'yes', ai: 'no', roles: [] },
    { actor: 'act-8', human: 'yes', ai: 'no', roles: [] },
  ];
  input.tenant.governed.prompterSources = ['agent-run-log'];
  input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-8', account: 'user', app: null });
  input.steps[0].found.splice(4, 0, { type: 'participant', id: 'pa-3', role: 'prompter', actor: 'act-7', source: 'agent-run-log', detail: 'run 1', at: gh('09:00:00') });
  return input;
}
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

describe('resolved, per ADR 0005', () => {
  const resolved: Record<keyof EvidenceDimensions, readonly string[]> = {
    authority: ['approved-requirement', 'approved-policy'],
    claim: ['reported-pass'],
    basis: ['approved-trusted-check-result', 'artifact-with-claim'],
    provenance: ['established'],
    revision: ['match-established'],
    sufficiency: ['human-confirmed-in-scope'],
  };

  test('a dimension is unresolved exactly when its value is outside the resolved set, over all 2,880 states', () => {
    let count = 0;
    for (const authority of obligationAuthorities)
      for (const claim of claims)
        for (const basis of evidenceBases)
          for (const provenance of provenances)
            for (const revision of revisionApplicabilities)
              for (const sufficiency of sufficiencies) {
                const d: EvidenceDimensions = { authority, claim, basis, provenance, revision, sufficiency };
                const want = (Object.keys(resolved) as (keyof EvidenceDimensions)[]).filter((k) => !resolved[k].includes(d[k]));
                assert.deepEqual(unresolvedDimensions(d), want);
                count++;
              }
    assert.equal(count, 2880);
  });
});

describe('approvals that stand at merge (ADR 0003, ADR 0005)', () => {
  test('a dismissal withdraws an approval', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'), review('rv-3', 'act-8', 'dismissed', '09:58:00', { dismisses: 'rv-2', dismissedBy: 'act-7' }));
    assert.deepEqual([approvalOf(report(input), 'rv-2').stands, approvalOf(report(input), 'rv-2').notStandingBecause], [false, { state: 'dismissed', by: 'rv-3' }]);
  });

  test('a later changes-requested by the same reviewer replaces it; a comment does not', () => {
    const replaced = governedInput();
    replaced.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'), review('rv-3', 'act-8', 'changes-requested', '09:57:00'));
    assert.deepEqual(approvalOf(report(replaced), 'rv-2').notStandingBecause, { state: 'replaced', by: 'rv-3' });
    const commented = governedInput();
    commented.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'), review('rv-3', 'act-8', 'commented', '09:57:00'));
    assert.equal(approvalOf(report(commented), 'rv-2').stands, true);
  });

  test('replacement follows source time, not recording order', () => {
    const input = governedInput();
    // The newer changes-requested is collected first; the older approval later.
    input.steps[0].found.push(review('rv-3', 'act-8', 'changes-requested', '09:57:00'));
    input.steps[1].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    assert.deepEqual(approvalOf(report(input), 'rv-2').notStandingBecause, { state: 'replaced', by: 'rv-3' });
    const older = governedInput();
    older.steps[0].found.push(review('rv-3', 'act-8', 'changes-requested', '09:55:30'));
    older.steps[1].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    assert.equal(approvalOf(report(older), 'rv-2').stands, true);
  });

  test('equal times: recording order breaks the tie', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'), review('rv-3', 'act-8', 'changes-requested', '09:56:00'));
    assert.equal(approvalOf(report(input), 'rv-2').stands, false);
    const reversed = governedInput();
    reversed.steps[0].found.push(review('rv-3', 'act-8', 'changes-requested', '09:56:00'), review('rv-2', 'act-8', 'approved', '09:56:00'));
    assert.equal(approvalOf(report(reversed), 'rv-2').stands, true);
  });

  test('a review with no account replaces nothing and is replaced by nothing', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', null, 'approved', '09:56:00'), review('rv-3', null, 'changes-requested', '09:57:00'));
    assert.equal(approvalOf(report(input), 'rv-2').stands, true);
  });
});

describe('flags (ADR 0005)', () => {
  test('the worked example raises exactly no independent human, only AI, and unresolved at approval', () => {
    assert.deepEqual(flags(report(workedInput())), [
      'approved-while-obligations-unresolved:raised:rv-1',
      'no-independent-human-approval:raised:-',
      'only-ai-approval:raised:-',
    ]);
  });

  test('an independent human approval clears no-independent-human-approval, and an AI-no approval clears only-ai-approval', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    const f = flags(report(input));
    assert.ok(!f.some((x) => x.startsWith('no-independent-human-approval')));
    assert.ok(!f.some((x) => x.startsWith('only-ai-approval')));
  });

  test('a human approver whose independence is unknown still raises no-independent-human-approval', () => {
    const input = governedInput();
    input.tenant.governed.prompterSources = [];
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    assert.ok(flags(report(input)).includes('no-independent-human-approval:raised:-'));
  });

  test('an approver whose AI fact is unknown makes only-ai-approval undetermined, never dropped', () => {
    const input = mutable(workedInput());
    input.steps[0].found[1].app = 'mystery-bot';
    assert.ok(flags(report(input)).includes('only-ai-approval:undetermined:-'));
  });

  test('no approval at all raises no-independent-human-approval and not only-ai-approval', () => {
    const input = mutable(workedInput());
    input.steps[0].found.splice(8, 1);
    const r = report(input);
    assert.deepEqual(flags(r), ['no-independent-human-approval:raised:-']);
    // ADR 0014, 2026-10-19 amendment: question 3 still lists the evidence, with no approval to hold it against.
    const answer = r.answers.evidenceAtApproval;
    assert.ok(answer.status === 'stated' && answer.facts.approvals.length === 0 && answer.facts.evidence.length > 0, answer.status);
    assert.ok(renderAuditorReport(r).includes('No approval is recorded, so no evidence is held against one, and none is shown as evidence anyone approved on.'));
  });

  test('unresolved at approval uses the latest snapshot: late evidence drops the evidence dimensions from the flag', () => {
    const input = governedInput();
    input.tenant.governed.authorizationRules = [{ id: 'rule-1', via: 'jira-transition:Approved', role: null }];
    input.steps[0].found.splice(9, 0, { type: 'authorization', id: 'au-1', obligation: 'ob-1', actor: 'act-8', via: 'jira-transition:Approved', contentHash: '5e5e'.repeat(16), at: gh('08:00:00') });
    // act-8 approves at 10:20, found by a 10:25 run; the evidence, from 10:15, is found by the 10:30 run.
    // A confirmation names collected evidence, so none can exist before this approval (ADR 0007): sufficiency stays unresolved.
    input.steps[0].found = input.steps[0].found.filter((i: any) => i.id !== 'rv-1');
    input.steps.splice(1, 0, { kind: 'collection', id: 'r-1020', start: '2026-10-12T10:25:00Z', end: '2026-10-12T10:25:01Z', head: A, found: [review('rv-2', 'act-8', 'approved', '10:20:00')], unreached: [] });
    input.steps[2].found = input.steps[2].found.slice(0, 2).map((i: any) => ({ ...i, at: gh('10:15:00') }));
    const r = report(input);
    const a = stated(r, 'evidenceAtApproval').approvals[0]!;
    assert.equal(a.snapshot.obligations[0]!.dimensions.basis, 'assertion-only');
    assert.equal(a.revisions.at(-1)!.obligations[0]!.dimensions.basis, 'artifact-with-claim');
    const flag = r.flags.find((f) => f.id === 'approved-while-obligations-unresolved')!;
    assert.equal(flag.why, 'In its latest revised snapshot, ob-1 was unresolved in sufficiency (unknown).');
  });

  test('a standing approval of a commit other than the merged head raises approved-revision-not-merged', () => {
    const input = mutable(workedInput());
    input.steps[1].found.push({ type: 'commit', sha: 'e'.repeat(40), tree: 'f'.repeat(40), parents: [A], at: gh('10:25:00') });
    input.steps[2].found[0].headAtMerge = 'e'.repeat(40);
    input.steps[1].head = input.steps[2].head = 'e'.repeat(40);
    assert.ok(flags(report(input)).includes('approved-revision-not-merged:raised:rv-1'));
    assert.ok(!flags(report(workedInput())).some((x) => x.startsWith('approved-revision-not-merged')));
  });

  test('a dismissed approval neither raises nor satisfies a flag', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'), review('rv-3', 'act-8', 'dismissed', '09:58:00', { dismisses: 'rv-2', dismissedBy: 'act-7' }));
    assert.ok(flags(report(input)).includes('no-independent-human-approval:raised:-'));
    assert.ok(!flags(report(input)).some((x) => x.endsWith(':rv-2')));
  });

  test('every flag says why and cites entries', () => {
    for (const f of report(workedInput()).flags) {
      assert.ok(f.why.trim().length > 0);
      assert.ok(f.support.length > 0, f.id);
    }
  });
});

describe('independence at merge', () => {
  test('question 4 lists every governed prompter, and an approver who is any of them is not independent', () => {
    const input = governedInput();
    input.steps[0].found.splice(4, 0, { type: 'participant', id: 'pa-4', role: 'prompter', actor: 'act-8', source: 'agent-run-log', detail: 'run 0', at: gh('08:59:00') });
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    const r = report(input);
    const q4 = stated(r, 'approvals');
    assert.deepEqual(q4.prompters.established.map((p) => [p.participant, p.actor]), [['pa-4', 'act-8'], ['pa-3', 'act-7']]);
    assert.equal(approvalOf(r, 'rv-2').independence.value, 'not-independent');
    assert.ok(flags(r).includes('no-independent-human-approval:raised:-'));
    assert.match(renderAuditorReport(r), /- Prompters: `act-8`, `act-7`\. Named by agent-run-log, a governed source\. \(entries \d+(?:, |–)\d+\)/);
  });

  // R7: the claims are listed once, under the participant claims, and the prompter line counts them.
  test('question 4 lists each producer-reported participant claim once, and the prompter line names none of them', () => {
    const input = mutable(workedInput());
    const found = input.steps[0].found;
    const at = found.findIndex((x: { id?: string }) => x.id === 'pa-2');
    found.splice(at + 1, 0, { ...found[at], id: 'pa-5', detail: 'Co-Authored-By: Another' });
    const r = report(input);
    const q4 = stated(r, 'approvals');
    assert.equal(q4.prompters.why, 'No governed source names a prompter. The 2 producer-reported participant claims are recorded but never establish one.');
    const md = renderAuditorReport(r);
    const section = md.slice(md.indexOf('## 4. '), md.indexOf('### Approval ', md.indexOf('## 4. ')));
    for (const id of ['pa-2', 'pa-5']) assert.equal(section.split(`\`${id}\``).length - 1, 1, `${id} is named once in question 4`);
  });

  test('a governed prompter with no account is listed as such, and leaves other approvers independence unknown', () => {
    const input = governedInput();
    input.steps[0].found[4].actor = null;
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    const r = report(input);
    assert.deepEqual(stated(r, 'approvals').prompters.established.map((p) => p.actor), [null]);
    assert.equal(approvalOf(r, 'rv-2').independence.value, 'unknown');
    assert.match(renderAuditorReport(r), /- Prompter: an account the source doesn't name\. Named by agent-run-log, a governed source\./);
  });

  // ADR 0006: a change recorded later never improves an approval; ADR 0008: nothing after the merge clears a flag.
  test('a prompter established after the approval: the flags use the independence recorded with it, and question 4 shows the later value beside it', () => {
    const input = governedInput();
    const pa3 = input.steps[0].found.splice(4, 1)[0];
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    input.steps[1].found.unshift(pa3);
    const r = report(input);
    const a = approvalOf(r, 'rv-2');
    assert.equal(a.independence.value, 'unknown');
    assert.equal(a.laterIndependence?.value, 'independent');
    assert.ok(flags(r).includes('no-independent-human-approval:raised:-'));
    assert.match(renderAuditorReport(r), /- Independence from every participant recorded, including those recorded after the approval: `independent`\. .* This doesn't change the approval or its flags, which use the independence recorded with it\./);
  });

  test('an approval entry with no independence recorded reads unknown, never better', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    const ledger = buildLedger(input, deps);
    assert.equal(approvalOf(auditorReport(ledger), 'rv-2').independence.value, 'independent');
    const r = auditorReport({ entries: ledger.entries.map((e) => (e.kind === 'review' && e.id === 'rv-2' ? { ...e, independence: null } : e)) });
    const a = approvalOf(r, 'rv-2');
    assert.equal(a.independence.value, 'unknown');
    assert.equal(a.laterIndependence?.value, 'independent');
    assert.ok(flags(r).includes('no-independent-human-approval:raised:-'));
  });
});

describe('what the report refuses or reports', () => {
  test('an unmerged PR gets no auditor report', () => {
    const input = mutable(workedInput());
    input.steps.pop();
    assert.throws(() => report(input), /isn't merged.*handoff report/);
  });

  test('read errors become a notice, and the answers come from the entries that checked out', () => {
    // ev-2 comes after the merge here, so no snapshot cites it and the merge entry still checks out.
    const input = mutable(workedInput());
    const [ev2, link2] = input.steps[1].found.splice(2, 2);
    Object.assign(ev2.at, { time: '2026-10-12T10:50:00Z' });
    Object.assign(link2.at, { time: '2026-10-12T10:50:00Z' });
    input.steps.push({ kind: 'collection', id: 'r-2000', start: '2026-10-12T11:00:00Z', end: '2026-10-12T11:00:01Z', head: A, found: [ev2, link2], unreached: [] });
    const lines = serializeLedger(buildLedger(input, deps)).split('\n');
    const i = lines.findIndex((l) => l.includes('"kind":"evidence"') && l.includes('ev-2'));
    lines[i] = lines[i]!.replace('"success"', '"failure"');
    const read = readLedger(lines.join('\n'), { sha256Hex });
    assert.ok(read.errors.length > 0);
    const r = auditorReport(read);
    const notice = r.notices.find((n) => n.id === 'ledger-errors');
    assert.ok(notice !== undefined);
    assert.match(notice.why, new RegExp(`line ${i + 1}: hash-mismatch`));
    assert.match(notice.why, /computed from the \d+ entries that checked out/);
    assert.ok(!stated(r, 'evidenceAtApproval').approvals[0]!.items.some((x) => x.id === 'ev-2'));
  });

  test("a damaged entry the merge's snapshot cites makes the merge entry unreadable: the report refuses and says why, never that the PR isn't merged", () => {
    const lines = serializeLedger(buildLedger(workedInput(), deps)).split('\n');
    const i = lines.findIndex((l) => l.includes('"kind":"evidence"') && l.includes('ev-2'));
    lines[i] = lines[i]!.replace('"success"', '"failure"');
    const read = readLedger(lines.join('\n'), { sha256Hex });
    assert.ok(read.errors.some((e) => e.kind === 'missing-support'));
    assert.throws(() => auditorReport(read), (e: Error) => /no readable merge entry/.test(e.message) && /read errors?/.test(e.message) && !/isn't merged/.test(e.message));
  });

  test('a shadow report always says it is not audit-grade, and names who controls the clock', () => {
    const notice = report(workedInput()).notices.find((n) => n.id === 'not-audit-grade');
    assert.match(notice?.why ?? '', /operator/);
  });

  test("a dismissed approval of the landed commit doesn't make it approved", () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'), review('rv-3', 'act-8', 'dismissed', '09:58:00', { dismisses: 'rv-2', dismissedBy: 'act-7' }));
    input.steps[0].found = input.steps[0].found.filter((i: any) => i.id !== 'rv-1');
    Object.assign(input.steps[2].found[0], { landed: A, method: 'fast-forward', relation: 'same-commit' });
    assert.equal(stated(report(input), 'changed').landed.approved.value, 'no');
  });

  // Acts at 10:31 and 10:32: more than the skew tolerance before the merge at 10:40, so they count at merge.
  const op = (id: string, at: string, found: unknown[]) => ({ kind: 'operator', runBy: 'person', id, at: `2026-10-12T${at}Z`, found });
  const accept = op('op-1', '10:31:00', [{ type: 'risk-accepted', id: 'rk-1', obligation: 'ob-1', actor: 'act-7', scope: 's', reason: 'r', at: pb('10:31:00') }]);

  test('a retracted risk acceptance is not shown as accepted', () => {
    const input = mutable(workedInput());
    input.steps.splice(2, 0, accept);
    assert.deepEqual(stated(report(input), 'unresolved').obligations[0]!.riskAccepted.map((r) => r.id), ['rk-1']);
    input.steps.splice(3, 0, op('op-2', '10:32:00', [{ type: 'correction', id: 'co-1', corrects: 'rk-1', action: 'retract', actor: 'act-7', reason: 'Not mine to accept.', at: pb('10:32:00') }]));
    assert.deepEqual(stated(report(input), 'unresolved').obligations[0]!.riskAccepted, []);
  });

  test('every risk acceptance that stands is listed: a later one never replaces an earlier one (ADR 0010, 2026-10-20 amendment)', () => {
    const input = mutable(workedInput());
    const later = op('op-3', '10:32:00', [{ type: 'risk-accepted', id: 'rk-2', obligation: 'ob-1', actor: 'act-7', scope: 's2', reason: 'r2', at: pb('10:32:00') }]);
    input.steps.splice(2, 0, accept, later);
    assert.deepEqual(stated(report(input), 'unresolved').obligations[0]!.riskAccepted.map((r) => [r.id, r.scope]), [['rk-1', 's'], ['rk-2', 's2']]);
  });

  test("an act's actor facts are those recorded before it: a roster added later never improves them (ADR 0011)", () => {
    const input = mutable(workedInput());
    input.steps.splice(2, 0, accept, { kind: 'governance', id: 'gv-2', at: '2026-10-12T10:32:00Z', governed: { ...structuredClone(input.tenant.governed), roster: [{ actor: 'act-7', human: 'yes', ai: 'no', roles: [] }] } });
    const facts = stated(report(input), 'unresolved').obligations[0]!.riskAccepted[0]!.actorFacts;
    assert.deepEqual([facts.human.value, facts.ai.value, facts.independence.value], ['unknown', 'unknown', 'not-independent']);
    assert.match(facts.independence.why, /The actor is the PR author/);
  });

  test('the landed commit is always stated, with what is and isn\'t true of it', () => {
    const landed = stated(report(workedInput()), 'changed').landed;
    assert.deepEqual([landed.method, landed.relation, landed.approved.value, landed.evidenceRanOn, landed.posterStatedOn], ['squash', 'patch-equivalent-established', 'no', { atMerge: [], notAtMerge: [] }, { atMerge: [], notAtMerge: [] }]);
  });

  test('a retraction after the approval is marked on the item, and the obligation is unresolved at merge', () => {
    const input = governedInput();
    input.steps[0].found.push(review('rv-2', 'act-8', 'approved', '09:56:00'));
    // No evidence, so the claim is the only report: a check's outcome would report a pass of its own (ADR 0007).
    input.steps[1].found = [];
    input.steps.splice(2, 0, {
      kind: 'operator', runBy: 'person',
      id: 'op-1',
      at: '2026-10-12T10:34:00Z',
      found: [{ type: 'correction', id: 'co-1', corrects: 'cl-1', action: 'retract', actor: 'act-7', reason: 'Wrong criterion.', at: pb('10:34:00') }],
    });
    const r = report(input);
    const item = stated(r, 'evidenceAtApproval').approvals.find((a) => a.review === 'rv-2')!.items.find((x) => x.id === 'cl-1')!;
    assert.equal(item.retractedBy, 'co-1');
    assert.ok(stated(r, 'unresolved').obligations[0]!.unresolved.includes('claim'));
  });
});

describe('the Markdown', () => {
  // Rendered in each test, not here: a throw in a describe body isn't counted as a failed test.
  const rendered = () => {
    const r = report(workedInput());
    return { r, md: renderAuditorReport(r) };
  };

  test('every value a report can show has a meaning in Terms used', () => {
    const values = [
      ...obligationAuthorities, ...claims, ...evidenceBases, ...provenances, ...revisionApplicabilities, ...sufficiencies,
      ...summaryLabels, ...flagIds, 'raised', 'undetermined', 'existed', 'timing-unknown', 'after',
      'platform-recorded', 'pilotbook-recorded', 'producer-reported', 'yes', 'no', 'independent', 'not-independent',
      'dismissed', 'replaced', 'fast-forward', 'merge', 'squash', 'rebase', 'same-commit', 'patch-equivalent-established',
      'differs-established', 'author', 'prompter', 'co-author',
    ];
    assert.deepEqual(values.filter((x) => terms[x] === undefined), []);
  });

  test('sections come in the decided order', () => {
    const { r, md } = rendered();
    const order = ['# Auditor report', '## Notices', '## Flags', '## 1. ', '## 2. ', '## 3. ', '## 4. ', '## 5. ', '## Terms used', '## Ledger'].map((h) => md.indexOf(h));
    assert.ok(order.every((p) => p >= 0), String(order));
    assert.deepEqual(order, [...order].sort((a, b) => a - b));
  });

  test('every flag, every why and reason, every value, and the head hash appear', () => {
    const { r, md } = rendered();
    for (const f of r.flags) {
      assert.ok(md.includes(`\`${f.id}\``));
      assert.ok(md.includes(f.why));
    }
    for (const n of r.notices) assert.ok(md.includes(n.why));
    assert.ok(md.includes(r.ledgerHead.hash));
    for (const v of Object.values(stated(r, 'unresolved').obligations[0]!.dimensions)) assert.ok(md.includes(`\`${v}\``));
    assert.ok(md.includes(A));
  });

  test('the Terms section explains exactly the values the report uses', () => {
    const { r, md } = rendered();
    const terms = md.slice(md.indexOf('## Terms used'), md.indexOf('## Ledger'));
    assert.match(terms, /`assertion-only`: /);
    assert.match(terms, /`only-ai-approval`: /);
    assert.doesNotMatch(terms, /`approved-policy`/);
    assert.doesNotMatch(terms, /`mismatch-established`/);
  });

  test('a stated unknown is written as unknown with its reason, never left blank', () => {
    const { r, md } = rendered();
    assert.match(md, /Independence: `unknown`\. Not the PR author, and no governed source establishes a prompter\./);
  });

  test('rendering is deterministic', () => {
    assert.equal(renderAuditorReport(report(workedInput())), rendered().md);
  });
});

describe("question 3 shows each offered item's own values (ADR 0007)", () => {
  test('each item with its revision at the commit assessed, whether it is current, and whether the set holds it', () => {
    // At the merge-time snapshot of rv-1's revision: ev-1 failed on another commit, ev-2 is a pull_request run of A, ev-3 a push run of A.
    const input = mutable(workedInput());
    input.steps[1].found = [
      ...linkedEvidence('ev-1', BASE, gh('09:50:00')).map((e: any) => (e.type === 'evidence' ? { ...e, outcome: 'failure' } : e)),
      ...linkedEvidence('ev-2', null, gh('09:51:00')).map((e: any) => (e.type === 'evidence' ? { ...e, run: pullRequest(A) } : e)),
      ...linkedEvidence('ev-3', A, gh('09:52:00')),
    ];
    const a = stated(report(input), 'evidenceAtApproval').approvals[0]!;
    const revised = a.revisions.at(-1)!.obligations[0]!;
    assert.deepEqual(
      revised.evidence.map((e) => [e.id, e.revision, e.current, e.inSet]),
      [['ev-1', 'mismatch-established', false, false], ['ev-2', 'unknown', true, false], ['ev-3', 'match-established', true, true]],
    );
    assert.equal(revised.dimensions.claim, 'reported-pass');
    assert.deepEqual(a.snapshot.obligations[0]!.evidence, []);
  });
});

describe('governed inputs and versions in the report (ADR 0006)', () => {
  test("an approver's facts are those recorded before the approval: a later governance change never improves or weakens it", () => {
    // After the approval, coderabbit leaves the AI list, so act-9 is re-recorded with AI unknown.
    const input = mutable(workedInput());
    input.steps.splice(1, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:10:00Z', governed: { ...structuredClone(input.tenant.governed), version: 'test-2', aiApps: [] } });
    const r = report(input);
    assert.equal(approvalOf(r, 'rv-1').ai.value, 'yes');
    assert.ok(flags(r).includes('only-ai-approval:raised:-'), flags(r).join(', '));
  });

  test('questions 2 and 5 list the version current at merge, not the one it superseded', () => {
    const input = mutable(workedInput());
    const ob1 = input.steps[0].found.find((i: any) => i.id === 'ob-1');
    input.steps[1].found.unshift({ ...structuredClone(ob1), id: 'ob-1b', supersedes: 'ob-1', source: { ...ob1.source, contentHash: '7a7a'.repeat(16) }, at: { basis: 'platform-recorded', clock: 'jira', time: '2026-10-12T10:10:00Z' } });
    const r = report(input);
    assert.deepEqual(stated(r, 'required').obligations.map((o) => o.id), ['ob-1b']);
    assert.deepEqual(stated(r, 'unresolved').obligations.map((o) => o.obligation), ['ob-1b']);
  });
});

describe('links in the report (ADR 0006)', () => {
  test("an unlinked ticket is shown with who removed the link, when, and why, and its obligation still applies", () => {
    const input = mutable(workedInput());
    input.steps.splice(1, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:10:00Z', found: [{ type: 'correction', id: 'co-1', corrects: 'lk-1', action: 'retract', actor: 'act-7', reason: 'Linked the wrong ticket.', at: pb('10:10:00') }] });
    const r = report(input);
    const ob = stated(r, 'required').obligations[0]!;
    assert.equal(ob.id, 'ob-1');
    assert.equal(ob.linked?.removed?.id, 'co-1');
    assert.deepEqual(stated(r, 'unresolved').obligations.map((o) => o.obligation), ['ob-1']);
    assert.match(renderAuditorReport(r), /Unlinked by `act-7` \(`co-1`\), at 2026-10-12T10:10:00Z, `pilotbook-recorded` \(entry \d+\)\. Reason: "Linked the wrong ticket\." Its obligations still apply/);
  });

  test('question 2 says the author chooses what to link, whether or not anything is linked', () => {
    assert.match(renderAuditorReport(report(workedInput())), /chooses which tickets to link/);
    const nothing = mutable(workedInput());
    nothing.steps[0].found = nothing.steps[0].found.filter((i: any) => !['lk-1', 'ob-1', 'cl-1'].includes(i.id));
    nothing.steps[1].found = nothing.steps[1].found.filter((i: any) => i.type !== 'link');
    const r = report(nothing);
    assert.equal(r.answers.required.status, 'none');
    assert.match(renderAuditorReport(r), /\*\*None\.\*\* No ticket is linked[^\n]*No policy is in force at merge\.[^\n]*chooses which tickets to link/);
  });

  test('every shadow report carries the governed-inputs notice; question 2 lists policies, so no policies notice', () => {
    assert.deepEqual(report(workedInput()).notices.map((n) => n.id), ['not-audit-grade', 'governed-inputs-operator-supplied']);
  });
});

describe('commit statuses in the report (ADR 0007, 2026-10-15 amendment)', () => {
  /** The worked example with statuses on the head A, posted by `posters` in order, before the approval. */
  const withStatuses = (posters: readonly (string | null)[]) => {
    const input = mutable(workedInput());
    input.steps[1].found.push(...posters.flatMap((poster, i) => [status(`st-${i + 1}`, A, gh(`09:5${i}:30`), 'success', poster), evidenceLink(`st-${i + 1}`, gh(`09:5${i}:30`))]));
    return input;
  };
  const posterOf = (r: AuditorReport, id: string) => stated(r, 'evidenceAtApproval').evidence.find((e) => e.id === id)!.poster;

  test('question 3 states the poster and whether it is the PR author, as recorded', () => {
    const r = report(withStatuses(['act-7', 'act-9', null]));
    assert.deepEqual([1, 2, 3].map((i) => { const p = posterOf(r, `st-${i}`)!; return [p.actor, p.isAuthor]; }), [['act-7', 'yes'], ['act-9', 'no'], [null, 'unknown']]);
    for (const i of [1, 2, 3]) assert.ok(posterOf(r, `st-${i}`)!.why.length > 0);
    assert.ok(posterOf(r, 'st-1')!.support.length > 0, 'the author comparison cites the participant');
  });

  test("with no PR author recorded, whether the poster is the author isn't established", () => {
    const input = withStatuses(['act-7']);
    input.steps[0].found = input.steps[0].found.filter((i: { id?: string }) => i.id !== 'pa-1');
    assert.equal(posterOf(report(input), 'st-1')!.isAuthor, 'unknown');
  });

  test('evidence other than a status has no poster facts', () => {
    assert.equal(posterOf(report(withStatuses([])), 'ev-1'), null);
  });

  test('the Markdown says where a status ran as its poster states, and who posted it', () => {
    const md = renderAuditorReport(report(withStatuses(['act-7'])));
    assert.match(md, new RegExp(`ran on \`${A.slice(0, 12)}\`, as its poster states`));
    assert.match(md, /Poster: `act-7`\. It is the PR's author, as the platform records it\./);
  });

  test("question 1 lists statuses posted on the landed commit apart from evidence that ran on it: the poster's word places them", () => {
    const input = mutable(workedInput());
    input.steps.push({ kind: 'collection', id: 'r-1050', start: '2026-10-12T10:50:00Z', end: '2026-10-12T10:50:01Z', head: A, found: [status('st-9', C, gh('10:45:00'))], unreached: [] });
    const r = report(input);
    const landed = stated(r, 'changed').landed;
    assert.deepEqual([landed.evidenceRanOn, landed.posterStatedOn.atMerge, landed.posterStatedOn.notAtMerge.map((i) => i.id)], [{ atMerge: [], notAtMerge: [] }, [], ['st-9']]);
    assert.match(renderAuditorReport(r), /whose posters state the landed commit: `st-9`/);
  });

  test('a status is never trusted: the report lists why', () => {
    const e = stated(report(withStatuses(['act-7'])), 'evidenceAtApproval').approvals[0]!.revisions.at(-1)!.obligations[0]!.evidence.find((x) => x.id === 'st-1')!;
    assert.deepEqual([e.basis, e.provenance, e.revision, e.notTrusted?.unmet], ['artifact-with-claim', 'claimed', 'unknown', ['producer-not-platform', 'not-check-run']]);
  });
});

describe('CI-config entries in the report (ADR 0007, 2026-10-15 amendment)', () => {
  const CIRCLECI = { id: 'circleci', covers: { source: 'status' as const, contextPrefix: 'ci/circleci: ' }, paths: ['.circleci/**'] };
  /** The worked example with one status on the head A, under the given CI-config entries. */
  const withEntries = (ciConfig: readonly unknown[], context = 'ci/circleci: test') => {
    const input = mutable(workedInput());
    input.tenant.governed.ciConfig = ciConfig;
    input.steps[1].found.push(status('st-1', A, gh('09:50:30'), 'success', 'act-7', context), evidenceLink('st-1', gh('09:50:30')));
    return input;
  };
  const notice = (r: AuditorReport) => r.notices.find((n) => n.id === 'ci-config-tenant-statement');

  test("a notice says the entries are the tenant's statement, exactly when some evidence records one that covers it", () => {
    const r = report(withEntries([CIRCLECI]));
    assert.match(notice(r)!.why, /circleci \(statuses whose context starts with "ci\/circleci: ", paths \.circleci\/\*\*\)/);
    assert.match(notice(r)!.why, /the tenant's statement\. Fieldstation can't verify it/);
    assert.equal(notice(r)!.support.length, 1);
    assert.equal(notice(report(withEntries([]))), undefined);
    assert.equal(notice(report(withEntries([CIRCLECI], 'codecov/patch'))), undefined, 'an entry that covers nothing here');
  });

  test('the governed-inputs notice names the CI-config paths', () => {
    assert.match(report(workedInput()).notices.find((n) => n.id === 'governed-inputs-operator-supplied')!.why, /and the CI-config paths\./);
  });

  test('the Markdown names the entries each statement reads', () => {
    const md = renderAuditorReport(report(withEntries([CIRCLECI])));
    assert.match(md, /- CI-config edit, reading CI-config entry `circleci`: `unknown`\. /);
    assert.match(md, /- CI-config edit: `no-ci-config-edit`|- CI-config edit: `unknown`|- CI-config edit: `edits-ci-config`/, "a repo workflow's line names no entry");
    assert.match(md, /CI-config paths on the tenant's statement\./);
  });
});
