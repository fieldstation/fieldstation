import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import { auditorReport, renderAuditorReport, type ApprovalsFacts, type AuditorReport } from '../src/report/auditor-report.ts';
import { handoffReport, renderHandoffReport, type HandoffApprovalsFacts, type HandoffReport } from '../src/report/handoff-report.ts';
import { A, evidence, gh, mutable, pb, producer, pullRequest, status, workedInput } from './input-builder.ts';

// ADR 0005's 2026-10-19 amendment, with 0010's and 0014's: an approval's commit, as the platform
// names it, is established only by evidence whose run names that commit, recorded on the
// approval's clock strictly before it. In the worked example, rv-1 (09:55) names A, and ev-1 ran
// on A at 09:50, found by a later run; ev-2 ran on A at 10:20.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const auditor = (input: CollectedInput) => auditorReport(buildLedger(input, deps));
const handoff = (input: CollectedInput) => handoffReport(buildLedger(input, deps));

const flags = (r: AuditorReport) => r.flags.map((f) => `${f.id}:${f.state}:${f.review ?? '-'}`).sort();
const approvalOf = (r: AuditorReport, review: string): ApprovalsFacts['approvals'][number] => {
  assert.equal(r.answers.approvals.status, 'stated');
  return (r.answers.approvals as { facts: ApprovalsFacts }).facts.approvals.find((a) => a.review === review)!;
};
const handoffApprovalOf = (r: HandoffReport, review: string): HandoffApprovalsFacts['approvals'][number] => {
  assert.equal(r.answers.approvals.status, 'stated');
  return (r.answers.approvals as { facts: HandoffApprovalsFacts }).facts.approvals.find((a) => a.review === review)!;
};
const condition = (r: AuditorReport | HandoffReport) => r.summary.conditions.find((c) => c.id === 'approval-commit-not-established')!;

/** The worked example with ev-1's time moved, so nothing on A comes before the approval unless `at` does. */
function withEv1At(at: ReturnType<typeof gh> | ReturnType<typeof producer>): any {
  const input = mutable(workedInput());
  for (const i of input.steps[1].found) if (i.id === 'ev-1' || i.id === 'lk-ev-1-ob-1') i.at = at;
  return input;
}
/** The worked example's step 1 evidence replaced by one item. */
function withOnly(item: unknown): any {
  const input = mutable(workedInput());
  input.steps[1].found = [item];
  return input;
}
/** The worked example before any merge. */
function unmerged(input: any): any {
  input.steps.splice(2, 1);
  return input;
}
const notEstablished = (input: CollectedInput) => approvalOf(auditor(input), 'rv-1').commitPresence.established;

describe('an approved commit is established only by earlier evidence on it (ADR 0005, 2026-10-19 amendment)', () => {
  test('evidence on the named commit before the approval establishes it, though a later run collected it', () => {
    const p = approvalOf(auditor(workedInput()), 'rv-1').commitPresence;
    assert.equal(p.established, true);
    assert.equal(p.by?.id, 'ev-1');
    // ev-2 is on A too, but after the approval.
    assert.equal(p.others, 0);
    assert.match(p.why, /ev-1/);
    assert.ok(p.support.length > 0);
  });

  test('evidence on the named commit only after the approval establishes nothing', () => {
    const p = approvalOf(auditor(withEv1At(gh('09:58:00'))), 'rv-1').commitPresence;
    assert.equal(p.established, false);
    assert.equal(p.by, null);
    assert.ok(p.why.trim().length > 0);
  });

  test('evidence at the same second as the approval establishes nothing: it must be strictly earlier', () => {
    assert.equal(notEstablished(withEv1At(gh('09:55:00'))), false);
    assert.equal(notEstablished(withEv1At(gh('09:54:59'))), true);
  });

  test("a producer-reported time, or one on another clock, establishes nothing, whatever the gap: only the approval's own clock counts", () => {
    // A collected item never has a pilotbook-recorded time, so that case can't arise.
    assert.equal(notEstablished(withEv1At(producer('09:00:00'))), false);
    assert.equal(notEstablished(withEv1At({ basis: 'platform-recorded', clock: 'jira', time: '2026-10-12T09:00:00Z' } as never)), false);
  });

  test('evidence on another commit, or an artifact with no run, establishes nothing', () => {
    assert.equal(notEstablished(withOnly(evidence('ev-9', 'e'.repeat(40), gh('09:50:00')))), false);
    assert.equal(notEstablished(withOnly(evidence('ev-9', null, gh('09:50:00')))), false);
  });

  test("a pull_request run's head SHA and a commit status's SHA each establish it", () => {
    assert.equal(notEstablished(withOnly(evidence('ev-9', A, gh('09:50:00'), pullRequest(A)))), true);
    assert.equal(notEstablished(withOnly(status('st-1', A, gh('09:50:00')))), true);
  });

  test('a retracted item still establishes it: a retraction says what counts toward an obligation, not what GitHub recorded', () => {
    const input = mutable(workedInput());
    input.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:34:00Z', found: [{ type: 'correction', id: 'co-1', corrects: 'ev-1', action: 'retract', actor: 'act-7', reason: 'Flaky.', at: pb('10:34:00') }] });
    assert.equal(notEstablished(input), true);
  });

  test('question 4 names the earliest item that establishes it, and counts the others', () => {
    const input = mutable(workedInput());
    input.steps[1].found.push(evidence('ev-3', A, gh('09:45:00')), evidence('ev-4', A, gh('09:52:00')));
    const p = approvalOf(auditor(input), 'rv-1').commitPresence;
    assert.equal(p.by?.id, 'ev-3');
    assert.equal(p.others, 2);
  });
});

describe('approved-revision-not-merged follows whether the commit is established (ADR 0005, 2026-10-19 amendment)', () => {
  test('naming the merged head, established: not raised', () => {
    assert.ok(!flags(auditor(workedInput())).some((f) => f.startsWith('approved-revision-not-merged')));
  });

  test('naming the merged head, not established: undetermined, and the reason says GitHub names it', () => {
    const r = auditor(withEv1At(gh('09:58:00')));
    assert.ok(flags(r).includes('approved-revision-not-merged:undetermined:rv-1'));
    const why = r.flags.find((f) => f.id === 'approved-revision-not-merged')!.why;
    assert.match(why, /GitHub names/);
    assert.ok(why.includes(A));
  });

  test('naming another commit: raised, whether established or not', () => {
    const other = (established: boolean) => {
      const input = mutable(workedInput());
      const E = 'e'.repeat(40);
      input.steps[1].found.push({ type: 'commit', sha: E, tree: 'f'.repeat(40), parents: [A], at: gh('10:25:00') });
      input.steps[2].found[0].headAtMerge = E;
      input.steps[1].head = input.steps[2].head = E;
      if (!established) for (const i of input.steps[1].found) if (i.id === 'ev-1' || i.id === 'lk-ev-1-ob-1') i.at = gh('09:58:00');
      return auditor(input);
    };
    const established = other(true);
    const unestablished = other(false);
    assert.ok(flags(established).includes('approved-revision-not-merged:raised:rv-1'));
    assert.ok(flags(unestablished).includes('approved-revision-not-merged:raised:rv-1'));
    const why = (r: AuditorReport) => r.flags.find((f) => f.id === 'approved-revision-not-merged')!.why;
    assert.match(why(established), /rv-1 approved/);
    assert.match(why(unestablished), /GitHub names/);
    assert.doesNotMatch(why(unestablished), /rv-1 approved/);
  });

  test('an approval that does not stand raises nothing, established or not', () => {
    const input = withEv1At(gh('09:58:00'));
    input.steps[0].found.push({ type: 'review', id: 'rv-2', reviewer: 'act-9', state: 'dismissed', commit: null, dismisses: 'rv-1', dismissedBy: 'act-7', at: gh('09:57:00') });
    assert.ok(!flags(auditor(input)).some((f) => f.startsWith('approved-revision-not-merged')));
  });

  test("question 4's Markdown says GitHub names the commit when it isn't established, and approved when it is", () => {
    // Question 1 lists the commit in full, so question 4 writes its first 12 digits.
    const a = A.slice(0, 12);
    assert.match(renderAuditorReport(auditor(workedInput())), new RegExp(`- Approved \`${a}\``));
    const md = renderAuditorReport(auditor(withEv1At(gh('09:58:00'))));
    assert.match(md, new RegExp(`- GitHub names \`${a}\``));
    assert.doesNotMatch(md, new RegExp(`- Approved \`${a}\``));
  });
});

/** The worked example landed by fast-forward, so the landed commit is the merged head, A. */
function fastForward(input: any): any {
  Object.assign(input.steps[2].found[0], { landed: A, method: 'fast-forward', relation: 'same-commit' });
  return input;
}
const landedApproved = (r: AuditorReport) => {
  assert.equal(r.answers.changed.status, 'stated');
  return (r.answers.changed as Extract<AuditorReport['answers']['changed'], { status: 'stated' }>).facts.landed.approved;
};

describe("question 1's approval of the landed commit follows whether the commit is established (#119; ADR 0005, 2026-10-19 amendment)", () => {
  test('naming the landed commit, established: yes, naming the approval', () => {
    const f = landedApproved(auditor(fastForward(mutable(workedInput()))));
    assert.equal(f.value, 'yes');
    assert.deepEqual(f.approvals.map((a) => a.id), ['rv-1']);
  });

  test('naming the landed commit, not established: unknown, naming the approval and why', () => {
    const r = auditor(fastForward(withEv1At(gh('09:58:00'))));
    const f = landedApproved(r);
    assert.equal(f.value, 'unknown');
    assert.deepEqual(f.approvals.map((a) => a.id), ['rv-1']);
    assert.match(f.why, /Nothing establishes that commit/);
    // Question 1 and the flag say the same thing: neither reads as an approval of the landed commit.
    assert.ok(flags(r).includes('approved-revision-not-merged:undetermined:rv-1'));
    const md = renderAuditorReport(r);
    assert.match(md, /- Whether an approval standing at merge is for the landed commit is `unknown`: GitHub names it for `rv-1` \(entry \d+\)/);
    assert.doesNotMatch(md, /approved the landed commit/);
  });

  test('one established approval of the landed commit is enough: yes, naming only it', () => {
    const input = fastForward(mutable(workedInput()));
    // Another reviewer's rv-2 names A at 09:51. With ev-1 moved to 09:52, only rv-1 (09:55) comes after evidence on A.
    input.steps[0].found.push(
      { type: 'actor', id: 'act-8', account: 'user', app: null },
      { type: 'review', id: 'rv-2', reviewer: 'act-8', state: 'approved', commit: A, dismisses: null, dismissedBy: null, at: gh('09:51:00') },
    );
    for (const i of input.steps[1].found) if (i.id === 'ev-1' || i.id === 'lk-ev-1-ob-1') i.at = gh('09:52:00');
    const f = landedApproved(auditor(input));
    assert.equal(f.value, 'yes');
    assert.deepEqual(f.approvals.map((a) => a.id), ['rv-1']);
  });

  test('a squash landing: no, whether the approval of the merged head is established or not', () => {
    for (const input of [mutable(workedInput()), withEv1At(gh('09:58:00'))]) {
      const f = landedApproved(auditor(input));
      assert.equal(f.value, 'no');
      assert.deepEqual(f.approvals, []);
    }
    assert.match(renderAuditorReport(auditor(workedInput())), /- No approval standing at merge is for the landed commit\./);
  });

  test('an approval that does not stand counts for neither yes nor unknown', () => {
    const input = fastForward(withEv1At(gh('09:58:00')));
    input.steps[0].found.push({ type: 'review', id: 'rv-2', reviewer: 'act-9', state: 'dismissed', commit: null, dismisses: 'rv-1', dismissedBy: 'act-7', at: gh('09:57:00') });
    assert.equal(landedApproved(auditor(input)).value, 'no');
  });

  test("question 1's Markdown names the approval when yes", () => {
    assert.match(renderAuditorReport(auditor(fastForward(mutable(workedInput())))), /- `rv-1` \(entry \d+\), standing at merge, approved the landed commit\. Its commit is established as present before it \(question 4\)\./);
  });
});

describe('stands for the head can be unknown (ADR 0010, 2026-10-19 amendment)', () => {
  test('naming the head, established: yes', () => {
    assert.equal(handoffApprovalOf(handoff(unmerged(mutable(workedInput()))), 'rv-1').forHead.value, 'yes');
  });

  test('naming the head, not established: unknown, with the reason', () => {
    const r = handoff(unmerged(withEv1At(gh('09:58:00'))));
    const f = handoffApprovalOf(r, 'rv-1').forHead;
    assert.equal(f.value, 'unknown');
    assert.match(f.why, /GitHub names/);
    assert.match(renderHandoffReport(r), /- Stands for the head: `unknown`\./);
  });

  test('naming another commit: no, established or not', () => {
    const input = unmerged(withEv1At(gh('09:58:00')));
    const E = 'e'.repeat(40);
    input.steps[1].found.push({ type: 'commit', sha: E, tree: 'f'.repeat(40), parents: [A], at: gh('10:25:00') });
    input.steps[1].head = E;
    assert.equal(handoffApprovalOf(handoff(input), 'rv-1').forHead.value, 'no');
  });

  test('an unknown approval satisfies no fact: one it would flip reads unknown and names it', () => {
    // rv-1 is coderabbit's: AI yes. Alone and unknown, it would make "all from an AI" yes, so that reads unknown.
    const h = handoff(unmerged(withEv1At(gh('09:58:00')))).headFacts;
    assert.deepEqual(h.standing.reviews, []);
    assert.match(h.standing.why, /rv-1/);
    assert.equal(h.allAi.value, 'unknown');
    assert.match(h.allAi.why, /rv-1/);
    // It isn't from a human, so counting it wouldn't make "from an independent human" yes: that stays no, and names it.
    assert.equal(h.independentHuman.value, 'no');
    assert.match(h.independentHuman.why, /rv-1/);
  });

  test('an unknown approval that would make "from an independent human" yes makes it unknown', () => {
    const input = unmerged(withEv1At(gh('09:58:00')));
    // act-8 is a rostered human, and a governed source names act-7 as the prompter, so act-8 is independent.
    input.tenant.governed.roster = [{ actor: 'act-8', human: 'yes', ai: 'no', roles: [] }];
    input.tenant.governed.prompterSources = ['agent-run-log'];
    input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-8', account: 'user', app: null });
    input.steps[0].found.splice(4, 0, { type: 'participant', id: 'pa-3', role: 'prompter', actor: 'act-7', source: 'agent-run-log', detail: 'run 1', at: gh('09:00:00') });
    input.steps[0].found.push({ type: 'review', id: 'rv-2', reviewer: 'act-8', state: 'approved', commit: A, dismisses: null, dismissedBy: null, at: gh('09:56:00') });
    const r = handoff(input);
    const rv2 = handoffApprovalOf(r, 'rv-2');
    assert.deepEqual([rv2.human.value, rv2.independence.value, rv2.forHead.value], ['yes', 'independent', 'unknown']);
    assert.equal(r.headFacts.independentHuman.value, 'unknown');
    assert.match(r.headFacts.independentHuman.why, /rv-2/);
  });

  test('an unknown approval that changes nothing leaves each fact as it is, and the facts still name it', () => {
    // rv-2 by a second coderabbit account, established; rv-1 unknown. All from an AI is yes either way.
    const input = unmerged(withEv1At(gh('09:58:00')));
    input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-10', account: 'bot', app: 'coderabbit' });
    input.steps[1].found.push(evidence('ev-5', A, gh('09:59:00')));
    input.steps[1].found.push({ type: 'review', id: 'rv-2', reviewer: 'act-10', state: 'approved', commit: A, dismisses: null, dismissedBy: null, at: gh('10:00:00') });
    const r = handoff(input);
    assert.equal(handoffApprovalOf(r, 'rv-1').forHead.value, 'unknown');
    assert.equal(handoffApprovalOf(r, 'rv-2').forHead.value, 'yes');
    assert.deepEqual(r.headFacts.standing.reviews, ['rv-2']);
    assert.equal(r.headFacts.allAi.value, 'yes');
    assert.match(r.headFacts.allAi.why, /rv-1/);
  });
});

describe('the summary names an approval whose commit is not established (ADR 0014, 2026-10-19 amendment)', () => {
  test('auditor: holds and lists it, standing or not; not recorded when every commit is established', () => {
    const c = condition(auditor(withEv1At(gh('09:58:00'))));
    assert.equal(c.state, 'holds');
    assert.deepEqual(c.state === 'holds' ? c.items.map((i) => ({ review: i.review, revision: i.revision, stands: i.stands })) : null, [{ review: 'rv-1', revision: A, stands: true }]);
    assert.equal(condition(auditor(workedInput())).state, 'not-recorded');
  });

  test('handoff: the same', () => {
    assert.equal(condition(handoff(unmerged(withEv1At(gh('09:58:00'))))).state, 'holds');
    assert.equal(condition(handoff(unmerged(mutable(workedInput())))).state, 'not-recorded');
  });

  test('it sits right after the approval-of-another-commit condition', () => {
    const ids = auditor(workedInput()).summary.conditions.map((c) => c.id);
    assert.equal(ids[ids.indexOf('approval-other-revision') + 1], 'approval-commit-not-established');
  });
});
