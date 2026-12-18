import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput, SufficiencyItem } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { SupportedDimensions, TypedEntry } from '../src/ledger/entries.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { supportProblems } from '../src/ledger/support.ts';
import { auditorReport, type AuditorReport, type EvidenceAtApprovalFacts, type UnresolvedFacts } from '../src/report/auditor-report.ts';
import { renderAuditorReport } from '../src/report/render.ts';
import { A, BASE, evidence, evidenceLink, gh, mutable, pb, producer, pullRequest, workedInput } from './input-builder.ts';

// ADR 0007, Sufficiency: a confirmation counts only by a governed sufficiency
// rule, for this version at this commit, naming offered evidence, covering the
// whole criterion, from a human who isn't the author or an established prompter.
// When one counts, basis, provenance, and revision describe the evidence it names.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const build = (input: CollectedInput) => buildLedger(input, { sha256Hex, recordedBy: 'pilotbook-core-test' });
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const byItem = (ledger: Ledger, id: string) => typed(ledger).find((e) => 'id' in e && e.id === id)!;
const values = (d: SupportedDimensions) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.value])) as Record<keyof SupportedDimensions, string>;
const OTHER = 'e'.repeat(40);

/** A judgment by act-3, a rostered human who isn't the author: a confirmation that meets every condition unless changed. */
function judgment(over: Partial<SufficiencyItem> = {}): SufficiencyItem {
  return {
    type: 'sufficiency',
    id: 'su-1',
    obligation: 'ob-1',
    actor: 'act-3',
    value: 'human-confirmed-in-scope',
    scope: 'The suite run covers criterion 2.',
    revision: A,
    reason: 'Read the run.',
    evidence: ['ev-1'],
    coversWholeCriterion: true,
    at: pb('10:31:00'),
    ...over,
  };
}

/**
 * The worked example with act-3 (a rostered human) and act-4 (a rostered human with the qa role),
 * one sufficiency rule with no role, and ev-1 and ev-2 (push runs on the head A) offered for ob-1.
 * The judgments are an operator action at 10:31, before the merge at 10:40. `change` edits the input first.
 */
function judged(judgments: readonly SufficiencyItem[], change: (input: any) => void = () => {}) {
  const input = mutable(workedInput());
  input.tenant.governed.roster = [
    { actor: 'act-3', human: 'yes', ai: 'no', roles: [] },
    { actor: 'act-4', human: 'yes', ai: 'no', roles: ['qa'] },
  ];
  input.tenant.governed.sufficiencyRules = [{ id: 'sr-1', role: null }];
  input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-3', account: 'user', app: null }, { type: 'actor', id: 'act-4', account: 'user', app: null });
  input.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:31:00Z', found: [...judgments] });
  change(input);
  const ledger = build(input);
  const assessment = typed(ledger).filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment' && e.obligation.id === 'ob-1').at(-1)!;
  const report = auditorReport(ledger);
  const atMerge = stated(report).obligations.find((o) => o.obligation === 'ob-1')?.judgments ?? [];
  const cites = (name: keyof SupportedDimensions) => assessment.dimensions[name].support.map((r) => (ledger.entries[r.seq] as unknown as { id?: string; kind: string }).id ?? ledger.entries[r.seq]!.kind);
  return { ledger, report, dims: assessment.dimensions, ...values(assessment.dimensions), atMerge, unmet: (id = 'su-1') => atMerge.find((j) => j.id === id)!.unmet, cites };
}

const stated = (r: AuditorReport): UnresolvedFacts => {
  assert.equal(r.answers.unresolved.status, 'stated');
  return (r.answers.unresolved as { facts: UnresolvedFacts }).facts;
};

/** A governed prompter source and a prompter it establishes. */
const prompter = (actor: string) => (input: any) => {
  input.tenant.governed.prompterSources = ['agent-run-log'];
  input.steps[0].found.push({ type: 'participant', id: 'pa-9', role: 'prompter', actor, source: 'agent-run-log', detail: 'prompted the agent', at: gh('09:20:00') });
};

describe('who may confirm sufficiency (ADR 0007, Sufficiency)', () => {
  test('a confirmation that meets every condition counts', () => {
    const j = judged([judgment()]);
    assert.equal(j.sufficiency, 'human-confirmed-in-scope');
    assert.deepEqual(j.unmet(), []);
    assert.equal(j.atMerge[0]!.counts, true);
  });

  test('a confirmation counts only under a sufficiency rule in force when it was recorded', () => {
    const none = judged([judgment()], (i) => { i.tenant.governed.sufficiencyRules = []; });
    assert.equal(none.sufficiency, 'unknown');
    assert.deepEqual(none.unmet(), ['no-rule']);
    assert.equal((byItem(none.ledger, 'su-1') as TypedEntry<'sufficiency'>).rule, null);
    // A rule added after the judgment doesn't reach back (ADR 0006).
    const later = judged([judgment()], (i) => {
      const governed = structuredClone(i.tenant.governed);
      i.tenant.governed.sufficiencyRules = [];
      i.steps.splice(3, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:32:00Z', governed: { ...governed, version: 'test-2' } });
    });
    assert.equal(later.sufficiency, 'unknown');
    assert.deepEqual(later.unmet(), ['no-rule']);
  });

  test("the rule matched is the first in force with no role or a role the judge holds, recorded with the governance entry", () => {
    const rules = [{ id: 'sr-qa', role: 'qa' }, { id: 'sr-any', role: null }];
    const rule = (actor: string) => {
      const j = judged([judgment({ actor })], (i) => { i.tenant.governed.sufficiencyRules = rules; });
      const e = byItem(j.ledger, 'su-1') as TypedEntry<'sufficiency'>;
      assert.equal(j.ledger.entries[e.governance.seq]!.kind, 'governance');
      return e.rule;
    };
    assert.deepEqual(rule('act-4'), { id: 'sr-qa', role: 'qa' });
    assert.deepEqual(rule('act-3'), { id: 'sr-any', role: null });
    const qaOnly = judged([judgment()], (i) => { i.tenant.governed.sufficiencyRules = [rules[0]]; });
    assert.equal(qaOnly.sufficiency, 'unknown');
    assert.deepEqual(qaOnly.unmet(), ['no-rule']);
  });

  test('a confirmation counts only from a judge whose human fact is yes', () => {
    // act-9 is coderabbit's bot account: human no.
    const bot = judged([judgment({ actor: 'act-9' })]);
    assert.equal(bot.sufficiency, 'unknown');
    assert.deepEqual(bot.unmet(), ['judge-not-human']);
    // Off the roster, act-3's human fact is unknown.
    const unknown = judged([judgment()], (i) => { i.tenant.governed.roster = i.tenant.governed.roster.slice(1); });
    assert.equal(unknown.sufficiency, 'unknown');
    assert.deepEqual(unknown.unmet(), ['judge-not-human']);
  });

  test("the PR author's confirmation doesn't count", () => {
    const j = judged([judgment({ actor: 'act-7' })], (i) => { i.tenant.governed.roster.push({ actor: 'act-7', human: 'yes', ai: 'no', roles: [] }); });
    assert.equal(j.sufficiency, 'unknown');
    assert.deepEqual(j.unmet(), ['judge-not-independent']);
    assert.equal(j.atMerge[0]!.independence?.value, 'not-independent');
  });

  test("an established prompter's confirmation doesn't count", () => {
    const j = judged([judgment()], prompter('act-3'));
    assert.equal(j.sufficiency, 'unknown');
    assert.deepEqual(j.unmet(), ['judge-not-independent']);
  });

  test("unknown independence doesn't block a confirmation, and the report shows it with the reason", () => {
    // No governed source establishes a prompter, so act-3's independence is unknown.
    const j = judged([judgment()]);
    assert.equal(j.sufficiency, 'human-confirmed-in-scope');
    assert.equal(j.atMerge[0]!.independence?.value, 'unknown');
    assert.match(j.atMerge[0]!.independence!.why, /no governed source establishes a prompter/);
    // Another established prompter makes act-3 independent.
    assert.equal(judged([judgment()], prompter('act-4')).atMerge[0]!.independence?.value, 'independent');
  });
});

describe('what a confirmation states (ADR 0007, Sufficiency)', () => {
  test('a confirmation that names no evidence counts for nothing', () => {
    const j = judged([judgment({ evidence: [] })]);
    assert.equal(j.sufficiency, 'unknown');
    assert.deepEqual(j.unmet(), ['names-no-offered-evidence']);
  });

  test('a confirmation that names only evidence not offered for the criterion counts for nothing', () => {
    const j = judged([judgment({ evidence: ['ev-3'] })], (i) => { i.steps[1].found.push(evidence('ev-3', A, gh('10:00:00'))); });
    assert.equal(j.sufficiency, 'unknown');
    assert.deepEqual(j.unmet(), ['names-no-offered-evidence']);
  });

  test('a confirmation that does not cover the whole criterion does not resolve it', () => {
    const j = judged([judgment({ coversWholeCriterion: false })]);
    assert.equal(j.sufficiency, 'unknown');
    assert.deepEqual(j.unmet(), ['not-whole-criterion']);
  });

  test('a judgment counts only for the version and the commit it names', () => {
    const other = judged([judgment({ revision: OTHER })], (i) => {
      i.steps[0].found.splice(4, 0, { type: 'commit', sha: OTHER, tree: 'f'.repeat(40), parents: [BASE], at: producer('09:00:00') });
    });
    assert.equal(other.sufficiency, 'unknown');
    assert.deepEqual(other.unmet(), ['other-commit']);
    // A later version of the criterion: the judgment named ob-1, and ob-1b is required at merge.
    const version = judged([judgment()], (i) => {
      i.steps[3].found.unshift({ ...i.steps[0].found.find((x: { id?: string }) => x.id === 'ob-1'), id: 'ob-1b', text: 'Changed.', supersedes: 'ob-1', source: { system: 'jira', key: 'PAY-17', part: 'criterion 2', contentHash: '6e6e'.repeat(16) }, at: { basis: 'platform-recorded', clock: 'jira', time: '2026-10-12T10:33:00Z' } });
    });
    const ob1b = stated(version.report).obligations.find((o) => o.obligation === 'ob-1b')!;
    assert.equal(ob1b.dimensions.sufficiency, 'unknown');
    assert.deepEqual(ob1b.judgments.map((x) => [x.id, x.unmet]), [['su-1', ['other-version']]]);
  });

  test('every condition a confirmation misses is listed, in order', () => {
    const j = judged([judgment({ actor: 'act-7', evidence: [], coversWholeCriterion: false })], (i) => { i.tenant.governed.sufficiencyRules = []; });
    assert.deepEqual(j.unmet(), ['no-rule', 'judge-not-human', 'judge-not-independent', 'names-no-offered-evidence', 'not-whole-criterion']);
  });

  test('a retracted judgment counts for nothing, and the report says so', () => {
    const j = judged([judgment(), { type: 'correction', id: 'co-1', corrects: 'su-1', action: 'retract', actor: 'act-3', reason: 'Judged the wrong run.', at: pb('10:31:00') } as never]);
    assert.equal(j.sufficiency, 'unknown');
    assert.deepEqual(j.unmet(), ['retracted']);
  });
});

describe('lowering confidence and the latest judgment (ADR 0007, Sufficiency)', () => {
  test('insufficient and needs-review count from any recorded actor', () => {
    // act-7 is the author, off the roster: human unknown, not independent.
    for (const value of ['insufficient', 'needs-review'] as const) {
      const j = judged([judgment({ actor: 'act-7', value, evidence: [], coversWholeCriterion: false })], (i) => { i.tenant.governed.sufficiencyRules = []; });
      assert.equal(j.sufficiency, value);
      assert.deepEqual(j.unmet(), []);
    }
  });

  test('the latest judgment that counts sets sufficiency', () => {
    const insufficient = judgment({ id: 'su-2', value: 'insufficient' });
    assert.equal(judged([judgment(), insufficient]).sufficiency, 'insufficient');
    assert.equal(judged([{ ...insufficient, id: 'su-0' }, judgment()]).sufficiency, 'human-confirmed-in-scope');
    // A later confirmation that doesn't count leaves the earlier one standing. Another judge's is another action (ADR 0011).
    const j = judged([judgment()], (i) => i.steps.splice(3, 0, { kind: 'operator', runBy: 'person', id: 'op-2', at: '2026-10-12T10:31:00Z', found: [judgment({ id: 'su-2', actor: 'act-7' })] }));
    assert.equal(j.sufficiency, 'human-confirmed-in-scope');
    assert.deepEqual(j.cites('sufficiency').slice(0, 1), ['su-1']);
  });
});

describe('the confirmation-named set (ADR 0007, one coherent set)', () => {
  test('when a confirmation counts, basis, provenance, and revision describe the evidence it names, at its least confident', () => {
    // ev-1 is a push run on A; ev-2 a pull_request run on A, whose revision is unknown.
    const pr = (i: any) => { i.steps[1].found[2] = { ...i.steps[1].found[2], run: pullRequest(A) }; };
    const both = judged([judgment({ evidence: ['ev-1', 'ev-2'] })], pr);
    assert.deepEqual([both.basis, both.provenance, both.revision], ['artifact-with-claim', 'established', 'unknown']);
    for (const d of ['basis', 'provenance', 'revision'] as const) assert.deepEqual(both.cites(d).filter((x) => x.startsWith('ev-')), ['ev-1', 'ev-2'], d);
    // Naming only the less confident item: the set is what the judge named, not the best item.
    assert.equal(judged([judgment({ evidence: ['ev-2'] })], pr).revision, 'unknown');
    // Without a counting confirmation, the set is the one best item.
    assert.equal(judged([judgment({ evidence: ['ev-2'], value: 'needs-review' })], pr).revision, 'match-established');
  });

  test('a later counting insufficient replaces the confirmation, so the set is one item again', () => {
    const pr = (i: any) => { i.steps[1].found[2] = { ...i.steps[1].found[2], run: pullRequest(A) }; };
    const j = judged([judgment({ evidence: ['ev-2'] }), judgment({ id: 'su-2', value: 'insufficient' })], pr);
    assert.equal(j.revision, 'match-established');
  });

  test('a confirmation naming evidence that ran on another commit makes the revision mismatch-established', () => {
    const j = judged([judgment({ evidence: ['ev-1', 'ev-3'] })], (i) => {
      i.steps[0].found.splice(4, 0, { type: 'commit', sha: OTHER, tree: 'f'.repeat(40), parents: [BASE], at: producer('09:00:00') });
      i.steps[1].found.push(evidence('ev-3', OTHER, gh('10:00:00')), evidenceLink('ev-3', gh('10:00:00')));
    });
    assert.equal(j.sufficiency, 'human-confirmed-in-scope');
    assert.equal(j.revision, 'mismatch-established');
  });

  test('a confirmation counts only on the evidence it names that is still offered', () => {
    const retract = (link: string, id: string) => ({ type: 'correction', id, corrects: link, action: 'retract', actor: 'act-3', reason: 'Wrong run.', at: pb('10:31:00') }) as never;
    const rest = judged([judgment({ evidence: ['ev-1', 'ev-2'] }), retract('lk-ev-1-ob-1', 'co-1')]);
    assert.equal(rest.sufficiency, 'human-confirmed-in-scope');
    assert.deepEqual(rest.cites('basis').filter((x) => x.startsWith('ev-')), ['ev-2']);
    const none = judged([judgment(), retract('lk-ev-1-ob-1', 'co-1')]);
    assert.equal(none.sufficiency, 'unknown');
    assert.deepEqual(none.unmet(), ['names-no-offered-evidence']);
  });
});

describe('support for a human confirmation (ADR 0007, Ledger format)', () => {
  const j = judged([judgment()]);
  const { ledger, dims } = j;
  const r = (e: { seq: number; hash: string }) => ({ seq: e.seq, hash: e.hash });
  const support = dims.sufficiency.support;
  const without = (kind: string) => support.filter((x) => ledger.entries[x.seq]!.kind !== kind);
  const problems = (s: SupportedDimensions['sufficiency']['support']) => supportProblems({ ...dims, sufficiency: { value: 'human-confirmed-in-scope', support: s } }, A, ledger.entries);

  test("the ledger's own confirmation is supported, citing the judgment, the judge, the governance entry, the named evidence, and the participants read", () => {
    assert.deepEqual(problems(support), []);
    assert.deepEqual([...new Set(support.map((x) => ledger.entries[x.seq]!.kind))].sort(), ['actor', 'evidence', 'governance', 'link', 'participant', 'sufficiency']);
  });
  for (const kind of ['governance', 'evidence', 'actor', 'sufficiency']) {
    test(`a confirmation whose support leaves out the ${kind} entry is refused`, () => {
      assert.ok(problems(without(kind)).some((p) => /sufficiency: human-confirmed-in-scope needs/.test(p)), problems(without(kind)).join('\n'));
    });
  }
  test('a confirmation that matched no rule, or that does not cover the whole criterion, is refused', () => {
    const cases: [Partial<SufficiencyItem>, (i: any) => void][] = [[{ coversWholeCriterion: false }, () => {}], [{}, (i) => { i.tenant.governed.sufficiencyRules = []; }]];
    for (const [over, change] of cases) {
      const k = judged([judgment(over)], change);
      const su = byItem(k.ledger, 'su-1') as TypedEntry<'sufficiency'>;
      const cited = [r(su), r(byItem(k.ledger, 'act-3')), su.governance, r(byItem(k.ledger, 'ev-1'))];
      const p = supportProblems({ ...k.dims, sufficiency: { value: 'human-confirmed-in-scope', support: cited } }, A, k.ledger.entries);
      assert.ok(p.some((x) => /needs a governed sufficiency rule/.test(x)), p.join('\n'));
    }
  });
  test('a confirmation whose cited participants show the judge is the author is refused', () => {
    const author = typed(ledger).find((e): e is TypedEntry<'participant'> => e.kind === 'participant' && e.role === 'author')!;
    const forged = { ...author, seq: ledger.entries.length, actor: 'act-3' };
    const entries = [...ledger.entries, forged] as unknown as typeof ledger.entries;
    const p = supportProblems({ ...dims, sufficiency: { value: 'human-confirmed-in-scope', support: [...without('participant'), r(forged)] } }, A, entries);
    assert.ok(p.some((x) => /not independent/.test(x)), p.join('\n'));
  });
  test('basis, provenance, and revision citing evidence the confirmation does not name are refused', () => {
    const ev2 = byItem(ledger, 'ev-2');
    const set = { value: 'artifact-with-claim', support: [r(ev2)] } as const;
    const p = supportProblems({ ...dims, basis: set, provenance: { value: 'established', support: [r(ev2)] }, revision: { value: 'match-established', support: [r(typed(ledger).find((e) => e.kind === 'revision')!), r(ev2)] } }, A, ledger.entries);
    assert.ok(p.some((x) => /the evidence the confirmation names/.test(x)), p.join('\n'));
  });
});

describe('the report lists each judgment with the conditions it misses (ADR 0007)', () => {
  test("each approval snapshot lists the judgments in scope, whether each counts there, and why not", () => {
    // The author confirms at 10:31; the approval comes at 10:37; act-3 confirms at 10:44; the merge is at 10:50.
    const j = judged([judgment({ id: 'su-0', actor: 'act-7' })], (i) => {
      i.tenant.governed.roster.push({ actor: 'act-7', human: 'yes', ai: 'no', roles: [] });
      const rv = { ...i.steps[0].found.pop(), at: gh('10:37:00') };
      const merge = i.steps[3];
      i.steps.splice(
        3,
        1,
        { kind: 'collection', id: 'r-1038', start: '2026-10-12T10:38:00Z', end: '2026-10-12T10:38:02Z', head: A, found: [rv], unreached: [] },
        { kind: 'operator', runBy: 'person', id: 'op-2', at: '2026-10-12T10:44:00Z', found: [judgment({ at: pb('10:44:00') })] },
        { ...merge, id: 'r-1051', start: '2026-10-12T10:51:00Z', end: '2026-10-12T10:51:03Z', found: [{ ...merge.found[0], at: gh('10:50:00') }] },
      );
    });
    assert.equal(j.report.answers.evidenceAtApproval.status, 'stated');
    const atApproval = (j.report.answers.evidenceAtApproval as { facts: EvidenceAtApprovalFacts }).facts.approvals[0]!.snapshot.obligations[0]!.judgments;
    assert.deepEqual(atApproval.map((x) => [x.id, x.counts, x.unmet]), [['su-0', false, ['judge-not-independent']]]);
    assert.deepEqual(j.atMerge.map((x) => [x.id, x.counts]), [['su-0', false], ['su-1', true]]);
    const md = renderAuditorReport(j.report);
    assert.match(md, /`su-0`[^\n]*act-7 isn't independent of the change/);
  });
});
