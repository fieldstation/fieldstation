import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import { governanceSections, type EvidenceSnapshot, type SupportedDimensions, type TypedEntry } from '../src/ledger/entries.ts';
import { canonicalize } from '../src/ledger/jcs.ts';
import type { EntryKind, Ledger } from '../src/ledger/ledger.ts';
import { supportProblems } from '../src/ledger/support.ts';
import { A, evidenceLink, gh, jira, linkedEvidence, mutable, OB_HASH, pb, workedInput } from './input-builder.ts';

// ADR 0006: governed inputs pinned in the ledger, authorization, versions of a
// criterion, ticket and evidence links, claims with no obligation, and splits of
// compound criteria. Each rule is tested in both directions where it has two.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const build = (input: CollectedInput) => buildLedger(input, { sha256Hex, recordedBy: 'pilotbook-core-test' });
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const ofKind = <K extends EntryKind>(ledger: Ledger, kind: K) => typed(ledger).filter((e): e is TypedEntry<K> => e.kind === kind);
const byItem = (ledger: Ledger, id: string) => typed(ledger).filter((e) => 'id' in e && e.id === id);
const values = (d: SupportedDimensions) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.value])) as Record<keyof SupportedDimensions, string>;
const ref = (e: { seq: number; hash: string }) => ({ seq: e.seq, hash: e.hash });

/** The last assessment of an obligation, or undefined if it was never assessed. */
const assessment = (ledger: Ledger, id: string) => ofKind(ledger, 'assessment').filter((a) => a.obligation.id === id).at(-1);
const assessed = (ledger: Ledger, id: string) => values(assessment(ledger, id)!.dimensions);
const snapshotOf = (ledger: Ledger, review = 'rv-1'): EvidenceSnapshot => {
  const revised = ofKind(ledger, 'snapshot-revised').filter((s) => s.of.id === review).at(-1);
  return revised?.snapshot ?? (ofKind(ledger, 'review').find((r) => r.id === review)!.snapshot as EvidenceSnapshot);
};
const inSnapshot = (s: EvidenceSnapshot) => s.obligations.map((o) => o.obligation.id);

const OTHER_HASH = '7a7a'.repeat(16);
const RULE = { id: 'rule-1', via: 'jira-transition:Approved', role: null };

/** The worked example with a user account act-3, which tests may put on the roster, recorded in the first run. */
function withAct3(): any {
  const input = mutable(workedInput());
  input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-3', account: 'user', app: null });
  return input;
}
const authorization = (over: Record<string, unknown> = {}) => ({
  type: 'authorization',
  id: 'au-1',
  obligation: 'ob-1',
  actor: 'act-3',
  via: RULE.via,
  contentHash: OB_HASH,
  at: jira('08:30:00'),
  ...over,
});
/** Inserts items into the first run just after ob-1. */
const afterOb1 = (input: any, ...items: unknown[]) => {
  const at = input.steps[0].found.findIndex((i: any) => i.id === 'ob-1') + 1;
  input.steps[0].found.splice(at, 0, ...items);
};
const operator = (input: any, index: number, at: string, found: unknown[]) => input.steps.splice(index, 0, { kind: 'operator', runBy: 'person', id: `op-${index}`, at: `2026-10-12T${at}Z`, found });

describe('governed inputs are pinned in the ledger (ADR 0006)', () => {
  test('a governance entry follows opened, with the version, the approval, and a hash per section', () => {
    const input = workedInput();
    const ledger = build(input);
    const g = typed(ledger)[1] as TypedEntry<'governance'>;
    assert.equal(g.kind, 'governance');
    assert.deepEqual([g.version, g.approval, g.step], ['test-1', 'operator-supplied', null]);
    assert.deepEqual(Object.keys(g.sections).sort(), [...governanceSections].sort());
    for (const k of governanceSections) assert.equal(g.sections[k], sha256Hex(canonicalize(input.tenant.governed[k])), k);
  });

  test('changing one section changes only its hash', () => {
    const input = mutable(workedInput());
    input.tenant.governed.aiApps = ['other-bot'];
    const [before, after] = [build(workedInput()), build(input)].map((l) => (typed(l)[1] as TypedEntry<'governance'>).sections);
    for (const k of governanceSections) assert.equal(before![k] !== after![k], k === 'aiApps', k);
  });

  test('actor, participant, and authorization entries cite the governance entry in force', () => {
    const input = withAct3();
    input.tenant.governed.authorizationRules = [RULE];
    afterOb1(input, authorization());
    const ledger = build(input);
    const g = ref(typed(ledger)[1]!);
    for (const e of [...ofKind(ledger, 'actor'), ...ofKind(ledger, 'participant'), ...ofKind(ledger, 'authorization')]) assert.deepEqual(e.governance, g, `${e.kind} ${e.id}`);
  });

  test('a governance change appends a governance entry, and re-records only the actors and participants whose facts it changes', () => {
    const input = withAct3();
    afterOb1(input, { type: 'participant', id: 'pa-3', role: 'prompter', actor: 'act-3', source: 'agent-run-log', detail: 'run 1', at: gh('09:00:00') });
    input.steps.splice(1, 0, {
      kind: 'governance',
      id: 'gov-2',
      at: '2026-10-12T10:10:00Z',
      governed: { ...structuredClone(input.tenant.governed), version: 'test-2', roster: [{ actor: 'act-3', human: 'yes', ai: 'no', roles: ['product-owner'] }], prompterSources: ['agent-run-log'] },
    });
    const ledger = build(input);
    const changed = ofKind(ledger, 'governance').at(-1)!;
    assert.deepEqual([changed.version, changed.step], ['test-2', 'gov-2']);
    const reRecorded = typed(ledger).filter((e) => e.seq > changed.seq && (e.kind === 'actor' || e.kind === 'participant') && e.foundIn.step === 'governance');
    assert.deepEqual(reRecorded.map((e) => `${e.kind} ${(e as { id: string }).id}`), ['actor act-3', 'participant pa-3']);
    const act3 = byItem(ledger, 'act-3') as TypedEntry<'actor'>[];
    assert.deepEqual(act3.map((a) => [a.human.value, a.roles]), [['unknown', []], ['yes', ['product-owner']]]);
    assert.deepEqual(act3[1]!.governance, ref(changed));
    assert.deepEqual((byItem(ledger, 'pa-3') as TypedEntry<'participant'>[]).map((p) => p.knownBy), ['producer-claim', 'governed-source']);
    assert.equal(byItem(ledger, 'act-9').length, 1, 'act-9 is unchanged, so it is not re-recorded');
  });

  test('a roster corrected after an approval never improves it, even in a revised snapshot', () => {
    // act-3 authorizes ob-1 at 08:30, before the approval, but it is collected late, after a governance
    // change that puts act-3 on the roster. The assessment at merge counts it; the approval's revised snapshot doesn't.
    const input = withAct3();
    input.tenant.governed.authorizationRules = [RULE];
    input.steps.splice(1, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:10:00Z', governed: { ...structuredClone(input.tenant.governed), roster: [{ actor: 'act-3', human: 'yes', ai: 'no', roles: [] }] } });
    input.steps[2].found.unshift(authorization());
    const ledger = build(input);
    const revised = ofKind(ledger, 'snapshot-revised');
    assert.equal(revised.length, 1);
    assert.ok(revised[0]!.snapshot.existed.some((i) => i.id === 'au-1'), 'the authorization existed before the approval');
    assert.equal(values(revised[0]!.snapshot.obligations[0]!.dimensions).authority, 'unknown');
    assert.equal(assessed(ledger, 'ob-1').authority, 'approved-requirement');
  });
});

describe('authorization (ADR 0006): approved-requirement exactly when every condition holds', () => {
  type Case = { via?: string; contentHash?: string; actor?: string; roster?: unknown[]; role?: string | null; prompter?: string };
  const authorityWith = (c: Case) => {
    const input = withAct3();
    input.tenant.governed.authorizationRules = [{ ...RULE, role: c.role ?? null }];
    input.tenant.governed.roster = c.roster ?? [{ actor: 'act-3', human: 'yes', ai: 'no', roles: [] }];
    if (c.prompter !== undefined) {
      input.tenant.governed.prompterSources = ['agent-run-log'];
      afterOb1(input, { type: 'participant', id: 'pa-3', role: 'prompter', actor: c.prompter, source: 'agent-run-log', detail: 'run 1', at: gh('09:00:00') });
    }
    afterOb1(input, authorization({ via: c.via ?? RULE.via, contentHash: c.contentHash ?? OB_HASH, actor: c.actor ?? 'act-3' }));
    const ledger = build(input);
    return { ledger, authority: assessment(ledger, 'ob-1')!.dimensions.authority };
  };
  const human = (actor: string, roles: string[] = []) => ({ actor, human: 'yes', ai: 'no', roles });

  test('every condition met (independence unknown is allowed): approved-requirement, citing its support', () => {
    const { ledger, authority } = authorityWith({});
    assert.equal(authority.value, 'approved-requirement');
    const cited = authority.support.map((r) => typed(ledger)[r.seq]!);
    for (const kind of ['obligation', 'authorization', 'governance', 'actor'] as const) assert.ok(cited.some((e) => e.kind === kind), `cites the ${kind}`);
  });

  const cases: [string, Case, string][] = [
    ['a route that is no governed rule', { via: 'jira-comment' }, 'unknown'],
    ["another version's content hash", { contentHash: OTHER_HASH }, 'unknown'],
    ['an authorizer on no roster (human unknown)', { roster: [] }, 'unknown'],
    ['an authorizer the roster says is not human', { roster: [{ actor: 'act-3', human: 'no', ai: 'yes', roles: [] }] }, 'unknown'],
    ["an authorizer without the rule's role", { role: 'product-owner' }, 'unknown'],
    ["an authorizer with the rule's role", { role: 'product-owner', roster: [human('act-3', ['product-owner'])] }, 'approved-requirement'],
    ['the PR author as authorizer, though human', { actor: 'act-7', roster: [human('act-7')] }, 'unknown'],
    ['the established prompter as authorizer', { prompter: 'act-3' }, 'unknown'],
    ['an authorizer independent of an established prompter', { prompter: 'act-7' }, 'approved-requirement'],
  ];
  for (const [name, c, want] of cases) test(`${name}: ${want}`, () => assert.equal(authorityWith(c).authority.value, want));

  test('a retracted authorization stops counting', () => {
    const input = withAct3();
    input.tenant.governed.authorizationRules = [RULE];
    input.tenant.governed.roster = [human('act-3')];
    afterOb1(input, authorization());
    operator(input, 1, '10:10:00', [{ type: 'correction', id: 'co-1', corrects: 'au-1', action: 'retract', actor: 'act-3', reason: 'Wrong ticket.', at: pb('10:10:00') }]);
    assert.equal(assessed(build(input), 'ob-1').authority, 'unknown');
  });
});

describe('versions of a criterion (ADR 0006, Versions)', () => {
  /** ob-1 authorized by a rostered human; a new text, ob-1b, recorded in the run and at the time given. */
  const versioned = (run: number, at: ReturnType<typeof jira>) => {
    const input = withAct3();
    input.tenant.governed.authorizationRules = [RULE];
    input.tenant.governed.roster = [{ actor: 'act-3', human: 'yes', ai: 'no', roles: [] }];
    afterOb1(input, authorization());
    const v2 = { ...structuredClone(input.steps[0].found.find((i: any) => i.id === 'ob-1')), id: 'ob-1b', supersedes: 'ob-1', at };
    v2.source.contentHash = OTHER_HASH;
    if (run === 0) afterOb1(input, v2);
    else input.steps[run].found.unshift(v2);
    return input;
  };

  test("a new version's authority is unknown until it is authorized again", () => {
    const ledger = build(versioned(1, jira('10:10:00')));
    assert.equal(assessed(ledger, 'ob-1b').authority, 'unknown');
    const input = versioned(1, jira('10:10:00'));
    input.steps[1].found.splice(1, 0, authorization({ id: 'au-2', obligation: 'ob-1b', contentHash: OTHER_HASH, at: jira('10:12:00') }));
    assert.equal(assessed(build(input), 'ob-1b').authority, 'approved-requirement');
  });

  test('once superseded, a version is no longer assessed', () => {
    const ledger = build(versioned(1, jira('10:10:00')));
    const lastOf = (id: string) => assessment(ledger, id)!.seq;
    const v2 = byItem(ledger, 'ob-1b')[0]!;
    assert.ok(lastOf('ob-1') < v2.seq, 'no assessment of ob-1 after ob-1b');
    assert.ok(lastOf('ob-1b') > v2.seq);
  });

  test("claims and evidence links carry to the new version; a sufficiency judgment doesn't", () => {
    // ob-1b comes with the merge run, after the judgment of ob-1 names the evidence collected before it.
    const input = versioned(2, jira('10:10:00'));
    input.tenant.governed.sufficiencyRules = [{ id: 'sr-1', role: null }];
    operator(input, 2, '10:31:00', [
      { type: 'sufficiency', id: 'su-1', obligation: 'ob-1', actor: 'act-3', value: 'human-confirmed-in-scope', scope: 'criterion 2', revision: A, reason: 'Read the run.', evidence: ['ev-1'], coversWholeCriterion: true, at: pb('10:31:00') },
    ]);
    const ledger = build(input);
    assert.deepEqual(
      [assessed(ledger, 'ob-1b').claim, assessed(ledger, 'ob-1b').basis, assessed(ledger, 'ob-1b').sufficiency],
      ['reported-pass', 'artifact-with-claim', 'unknown'],
    );
    const ob1 = assessment(ledger, 'ob-1')!;
    assert.equal(values(ob1.dimensions).sufficiency, 'human-confirmed-in-scope', 'the judgment counted for the version it named');
  });

  test('a snapshot assesses the latest version not after the approval', () => {
    // 09:00 on Jira's clock is well before the 09:55 approval on GitHub's: ob-1b existed.
    assert.deepEqual(inSnapshot(snapshotOf(build(versioned(0, jira('09:00:00'))))), ['ob-1b']);
    // 10:10 is after the approval: the snapshot keeps ob-1, though ob-1b is recorded in the same run.
    assert.deepEqual(inSnapshot(snapshotOf(build(versioned(0, jira('10:10:00'))))), ['ob-1']);
  });

  test('a version whose timing is unknown is used, and listed as timing unknown', () => {
    // 09:52 on Jira's clock is within the skew tolerance of the 09:55 approval on GitHub's.
    const s = snapshotOf(build(versioned(0, jira('09:52:00'))));
    assert.deepEqual(inSnapshot(s), ['ob-1b']);
    assert.ok(s.timingUnknown.some((i) => i.id === 'ob-1b'));
    assert.ok(!snapshotOf(build(versioned(0, jira('09:00:00')))).timingUnknown.some((i) => i.id === 'ob-1b'));
  });

  test('an obligation whose ticket was linked after the approval is not in its snapshot', () => {
    const input = mutable(workedInput());
    input.steps[0].found.find((i: any) => i.id === 'lk-1').at = gh('10:00:00');
    const ledger = build(input);
    assert.deepEqual(inSnapshot(snapshotOf(ledger)), []);
    assert.ok(assessment(ledger, 'ob-1'), 'it is still assessed at the head');
  });
});

describe('links (ADR 0006)', () => {
  test("an unlinked ticket's obligations still apply", () => {
    const input = mutable(workedInput());
    operator(input, 1, '10:10:00', [{ type: 'correction', id: 'co-1', corrects: 'lk-1', action: 'retract', actor: 'act-7', reason: 'Linked by mistake.', at: pb('10:10:00') }]);
    const ledger = build(input);
    const merge = ofKind(ledger, 'merge')[0]!;
    assert.ok(byItem(ledger, 'co-1').length === 1);
    assert.equal(assessment(ledger, 'ob-1')!.revision, merge.headAtMerge);
    assert.deepEqual(assessed(ledger, 'ob-1'), assessed(build(workedInput()), 'ob-1'));
  });

  test('evidence counts for an obligation only through a link', () => {
    const input = mutable(workedInput());
    input.steps[1].found = input.steps[1].found.filter((i: any) => i.type !== 'link');
    assert.equal(assessed(build(input), 'ob-1').basis, 'assertion-only');
    assert.equal(assessed(build(workedInput()), 'ob-1').basis, 'artifact-with-claim');
  });

  test('a retracted link to failing evidence stops counting from the retraction on, and the retraction stays', () => {
    const input = mutable(workedInput());
    input.steps[1].found = linkedEvidence('ev-1', A, gh('09:50:00'));
    input.steps[1].found[0].outcome = 'failure';
    operator(input, 2, '10:35:00', [{ type: 'correction', id: 'co-1', corrects: 'lk-ev-1-ob-1', action: 'retract', actor: 'act-7', reason: 'This run tests another service.', at: pb('10:35:00') }]);
    const ledger = build(input);
    const [before, after] = ofKind(ledger, 'assessment').slice(-2).map((a) => values(a.dimensions));
    assert.deepEqual([before!.claim, after!.claim], ['reported-failure', 'reported-pass']);
    assert.equal((byItem(ledger, 'co-1')[0] as TypedEntry<'correction'>).reason, 'This run tests another service.');
    assert.equal(byItem(ledger, 'lk-ev-1-ob-1').length, 1, 'the link stays in the ledger');
  });

  test("a link made after an approval doesn't count for it, though the evidence existed", () => {
    const linkedLate = mutable(workedInput());
    linkedLate.steps[0].found.push({ ...linkedEvidence('ev-0', A, gh('09:45:00'))[0], at: gh('09:45:00') }, evidenceLink('ev-0', gh('10:00:00')));
    const s = snapshotOf(build(linkedLate));
    assert.ok(s.existed.some((i) => i.id === 'ev-0') && !s.existed.some((i) => i.id === 'lk-ev-0-ob-1'));
    assert.equal(values(ofKind(build(linkedLate), 'review')[0]!.snapshot!.obligations[0]!.dimensions).basis, 'assertion-only');
    const linkedBefore = mutable(workedInput());
    linkedBefore.steps[0].found.push(...linkedEvidence('ev-0', A, gh('09:45:00')));
    assert.equal(values(ofKind(build(linkedBefore), 'review')[0]!.snapshot!.obligations[0]!.dimensions).basis, 'artifact-with-claim');
  });
});

describe('claims with no obligation (ADR 0006)', () => {
  test('are recorded, never become obligations, and change no obligation', () => {
    const input = mutable(workedInput());
    afterOb1(input, { type: 'claim', id: 'cl-9', obligation: null, actor: 'act-7', value: 'reported-failure', where: 'pr-body', at: gh('09:42:00') });
    const ledger = build(input);
    assert.equal((byItem(ledger, 'cl-9')[0] as TypedEntry<'claim'>).obligation, null);
    assert.deepEqual(ofKind(ledger, 'obligation').map((o) => o.id), ['ob-1']);
    assert.deepEqual(assessed(ledger, 'ob-1'), assessed(build(workedInput()), 'ob-1'));
  });
});

describe('compound criteria (ADR 0006)', () => {
  const part = (id: string, name: string, hash: string, at: string) => ({
    type: 'obligation',
    id,
    source: { system: 'jira', key: 'PAY-17', part: name, contentHash: hash },
    text: `${name} of criterion 2`,
    link: null,
    supersedes: null,
    parent: 'ob-1',
    splitBy: 'act-3',
    at: pb(at),
  });
  /** ob-1 authorized by a rostered human, then split by an operator at the time given. */
  const split = (at: string) => {
    const input = withAct3();
    input.tenant.governed.authorizationRules = [RULE];
    input.tenant.governed.roster = [{ actor: 'act-3', human: 'yes', ai: 'no', roles: [] }];
    afterOb1(input, authorization());
    operator(input, 1, at, [part('ob-1a', 'criterion 2a', '1a1a'.repeat(16), at), part('ob-1b', 'criterion 2b', '1b1b'.repeat(16), at)]);
    return input;
  };

  test('once split, the parts are assessed instead of the parent', () => {
    const ledger = build(split('10:10:00'));
    const parts = byItem(ledger, 'ob-1a')[0]!.seq;
    assert.ok(ofKind(ledger, 'assessment').filter((a) => a.seq > parts).every((a) => a.obligation.id !== 'ob-1'));
    assert.ok(assessment(ledger, 'ob-1a') && assessment(ledger, 'ob-1b'));
  });

  test("a part's authority comes from its own authorization, never the parent's", () => {
    assert.equal(assessed(build(split('10:10:00')), 'ob-1a').authority, 'unknown');
    const input = split('10:10:00');
    input.steps[2].found.unshift(authorization({ id: 'au-2', obligation: 'ob-1a', contentHash: '1a1a'.repeat(16), at: jira('10:15:00') }));
    const ledger = build(input);
    assert.deepEqual([assessed(ledger, 'ob-1a').authority, assessed(ledger, 'ob-1b').authority], ['approved-requirement', 'unknown']);
  });

  test('evidence and claims about the parent count for no part', () => {
    const ledger = build(split('10:10:00'));
    assert.deepEqual([assessed(ledger, 'ob-1a').basis, assessed(ledger, 'ob-1a').claim], ['none', 'unaddressed']);
  });

  test('a split after the approval leaves its snapshot assessing the parent whole', () => {
    assert.deepEqual(inSnapshot(snapshotOf(build(split('10:10:00')))), ['ob-1']);
  });

  // ADR 0011: who split it, and the operator route for authorizing a part.
  test("a part's entry records who split it, and every other obligation records null", () => {
    assert.deepEqual(ofKind(build(split('10:10:00')), 'obligation').map((o) => [o.id, o.splitBy]), [['ob-1', null], ['ob-1a', 'act-3'], ['ob-1b', 'act-3']]);
  });

  const OPERATOR_RULE = { id: 'rule-op', via: 'operator', role: null };
  /** The split, a governed rule for the operator route, then `actor` authorizes ob-1a through the CLI at 10:11, recording `found` first. */
  const operatorAuthorizes = (actor: string, ...found: unknown[]) => {
    const input = split('10:10:00');
    input.tenant.governed.authorizationRules = [RULE, OPERATOR_RULE];
    operator(input, 2, '10:11:00', [...found, authorization({ id: 'au-9', obligation: 'ob-1a', actor, via: 'operator', contentHash: '1a1a'.repeat(16), at: pb('10:11:00') })]);
    return input;
  };

  test('an operator authorization of a part counts under a governed rule whose route is operator', () => {
    const ledger = build(operatorAuthorizes('act-3'));
    assert.deepEqual((byItem(ledger, 'au-9')[0] as TypedEntry<'authorization'>).rule, { id: 'rule-op', role: null });
    assert.deepEqual([assessed(ledger, 'ob-1a').authority, assessed(ledger, 'ob-1b').authority], ['approved-requirement', 'unknown']);
  });

  test('without a governed operator rule, an operator authorization is recorded and counts for nothing', () => {
    const input = operatorAuthorizes('act-3');
    input.tenant.governed.authorizationRules = [RULE];
    const ledger = build(input);
    assert.equal((byItem(ledger, 'au-9')[0] as TypedEntry<'authorization'>).rule, null);
    assert.equal(assessed(ledger, 'ob-1a').authority, 'unknown');
  });

  test("the operator route adds no condition and removes none: the PR author's authorization doesn't count", () => {
    const input = operatorAuthorizes('act-7');
    input.tenant.governed.roster.push({ actor: 'act-7', human: 'yes', ai: 'no', roles: [] });
    assert.equal(assessed(build(input), 'ob-1a').authority, 'unknown');
  });

  test("an operator not yet in the ledger is recorded by their own action, with the roster's facts", () => {
    const input = operatorAuthorizes('act-8', { type: 'actor', id: 'act-8', account: 'user', app: null });
    input.tenant.governed.roster.push({ actor: 'act-8', human: 'yes', ai: 'no', roles: [] });
    const ledger = build(input);
    const actor = byItem(ledger, 'act-8')[0] as TypedEntry<'actor'>;
    assert.deepEqual([actor.human.value, actor.human.basis, actor.foundIn], ['yes', 'governed-roster', { step: 'operator', id: 'op-2' }]);
    assert.equal(assessed(ledger, 'ob-1a').authority, 'approved-requirement');
  });
});

describe('the support check for approved-requirement (ADR 0006)', () => {
  const input = withAct3();
  input.tenant.governed.authorizationRules = [{ ...RULE, role: 'product-owner' }];
  input.tenant.governed.roster = [{ actor: 'act-3', human: 'yes', ai: 'no', roles: ['product-owner'] }];
  afterOb1(input, authorization());
  const ledger = build(input);
  const a = assessment(ledger, 'ob-1')!;
  const without = (kind: string) => ({ ...a.dimensions, authority: { ...a.dimensions.authority, support: a.dimensions.authority.support.filter((r) => typed(ledger)[r.seq]!.kind !== kind) } });
  const problems = (d: SupportedDimensions, entries = ledger.entries) => supportProblems(d, a.revision, entries);

  test("the ledger's own approved-requirement is supported", () => {
    assert.equal(a.dimensions.authority.value, 'approved-requirement');
    assert.deepEqual(problems(a.dimensions), []);
  });
  for (const kind of ['governance', 'actor', 'authorization', 'obligation']) {
    test(`refused without the ${kind} entry`, () => assert.ok(problems(without(kind)).some((p) => /authority: approved-requirement needs/.test(p)), problems(without(kind)).join('\n')));
  }
  const edited = (change: (e: any) => void) => {
    const entries = structuredClone(ledger.entries) as any[];
    for (const e of entries) change(e);
    return problems(a.dimensions, entries);
  };
  test('refused when the cited authorizer is not human yes', () => {
    assert.ok(edited((e) => { if (e.kind === 'actor' && e.id === 'act-3') e.human.value = 'unknown'; }).some((p) => /needs an authorization/.test(p)));
  });
  test("refused when the cited authorizer lacks the rule's role", () => {
    assert.ok(edited((e) => { if (e.kind === 'actor' && e.id === 'act-3') e.roles = []; }).some((p) => /needs an authorization/.test(p)));
  });
  test('refused when the authorization matched no governed rule', () => {
    assert.ok(edited((e) => { if (e.kind === 'authorization') e.rule = null; }).some((p) => /needs an authorization/.test(p)));
  });
});
