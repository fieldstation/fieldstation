import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { appendToLedger } from '../src/ledger/append.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { SupportedDimensions, TypedEntry } from '../src/ledger/entries.ts';
import { canonicalize } from '../src/ledger/jcs.ts';
import { readLedger, serializeLedger } from '../src/ledger/jsonl.ts';
import type { Ledger, LedgerEntry } from '../src/ledger/ledger.ts';
import { declaredRunBy } from '../src/ledger/run-by.ts';
import { supportProblems } from '../src/ledger/support.ts';
import { auditorReport, type AuditorReport, type EvidenceAtApprovalFacts, type RequiredFacts, type UnresolvedFacts } from '../src/report/auditor-report.ts';
import { renderAuditorReport } from '../src/report/render.ts';
import { A, evidence, gh, mutable, OB_HASH, pb, workedInput } from './input-builder.ts';

// ADR 0011's 2026-10-20 amendment, who ran an operator command: every operator step declares whether a person or an
// agent ran it, and every item it records carries that declaration, except the operator's own actor. An entry written
// before the declaration existed reads unknown, never person. A confirmation and an operator authorization count only
// when declared person (ADR 0007's seventh condition, ADR 0006's fifth); a split declared agent is refused. Links, risk
// acceptances, retractions, needs-review, and insufficient count whatever the declaration.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const build = (input: CollectedInput) => buildLedger(input, deps);
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const byItem = (ledger: Ledger, id: string) => typed(ledger).find((e) => 'id' in e && e.id === id && e.kind !== 'actor') as TypedEntry & { runBy?: string };
const assessed = (ledger: Ledger, id: string) => typed(ledger).filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment' && e.obligation.id === id).at(-1)!;
const required = (r: AuditorReport) => (r.answers.required as { facts: RequiredFacts }).facts;
const unresolved = (r: AuditorReport) => (r.answers.unresolved as { facts: UnresolvedFacts }).facts;
const OP_RULE = { id: 'rule-op', via: 'operator', role: null };
const PART = '1a1a'.repeat(16);

type RunBy = 'person' | 'agent';
/** An operator step at 10:3x, declared `runBy`; with `runBy` undefined, a step with no declaration. */
const op = (id: string, mm: string, runBy: RunBy | undefined, found: unknown[]) => ({ kind: 'operator', id, at: `2026-10-12T10:${mm}:00Z`, ...(runBy === undefined ? {} : { runBy }), found });
const confirmation = (over: Record<string, unknown> = {}) => ({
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
});
const authorization = (over: Record<string, unknown> = {}) => ({ type: 'authorization', id: 'au-1', obligation: 'ob-1', actor: 'act-3', via: 'operator', contentHash: OB_HASH, at: pb('10:31:00'), ...over });
const part = (id: string, n: number, mm: string, splitBy = 'act-3') => ({
  type: 'obligation',
  id,
  source: { system: 'jira', key: 'PAY-17', part: `criterion 2.${n}`, contentHash: n === 1 ? PART : '1b1b'.repeat(16) },
  text: `Part ${n}.`,
  link: null,
  supersedes: null,
  parent: 'ob-1',
  splitBy,
  at: pb(`10:${mm}:00`),
});

/**
 * The worked example with act-3, a rostered human who isn't the author, and act-7, the author, on the roster; a
 * sufficiency rule and an operator authorization rule with no role; ev-1 (a push run on the head) offered for ob-1.
 * `steps` are operator steps put before the merge's run.
 */
function input(...steps: unknown[]): any {
  const i = mutable(workedInput());
  i.tenant.governed.roster = [
    { actor: 'act-3', human: 'yes', ai: 'no', roles: [] },
    { actor: 'act-7', human: 'yes', ai: 'no', roles: [] },
  ];
  i.tenant.governed.sufficiencyRules = [{ id: 'sr-1', role: null }];
  i.tenant.governed.authorizationRules = [OP_RULE];
  i.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-3', account: 'user', app: null });
  i.steps.splice(2, 0, ...steps);
  return i;
}
const problems = (i: unknown) => {
  const checked = validateCollectedInput(i);
  return checked.ok ? [] : [...checked.problems];
};

/**
 * The entries rewritten as an earlier writer would have left them, `change` applied to each, then rehashed and
 * rechained, with every reference to a rewritten entry's hash following it.
 */
function rewritten(ledger: Ledger, change: (e: Record<string, unknown>) => void): string {
  const hashes = new Map<string, string>();
  const follow = (v: unknown): unknown => {
    if (typeof v === 'string') return hashes.get(v) ?? v;
    if (Array.isArray(v)) return v.map(follow);
    if (typeof v === 'object' && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, follow(x)]));
    return v;
  };
  const out: LedgerEntry[] = [];
  for (const e of ledger.entries) {
    const { hash, ...body } = e as unknown as Record<string, unknown>;
    const next = follow(body) as Record<string, unknown>;
    change(next);
    next.prev = out.at(-1)?.hash ?? null;
    const rehashed = { ...next, hash: sha256Hex(canonicalize(next)) } as unknown as LedgerEntry;
    hashes.set(hash as string, rehashed.hash);
    out.push(rehashed);
  }
  return serializeLedger({ entries: out });
}
/** As written before the declaration existed: no entry has runBy. */
const undeclared = (ledger: Ledger) => rewritten(ledger, (e) => delete e.runBy);

describe('an operator step declares who ran it (ADR 0011, 2026-10-20 amendment)', () => {
  test('an operator step declares runBy, person or agent: missing or another value is refused', () => {
    assert.deepEqual(problems(input(op('op-1', '31', 'person', [confirmation()]))), []);
    assert.deepEqual(problems(input(op('op-1', '31', 'agent', [confirmation()]))), []);
    assert.match(problems(input(op('op-1', '31', undefined, [confirmation()]))).join('\n'), /steps\[2\]\.runBy: missing/);
    assert.match(problems(input({ ...op('op-1', '31', 'person', [confirmation()]), runBy: 'unknown' })).join('\n'), /steps\[2\]\.runBy/);
  });

  test('only an operator step declares runBy', () => {
    const i = input();
    i.steps[1].runBy = 'person';
    assert.match(problems(i).join('\n'), /steps\[1\]\.runBy: unexpected field/);
  });

  test('a step that records a part declared agent is refused', () => {
    assert.deepEqual(problems(input(op('op-1', '31', 'person', [part('pt-1', 1, '31'), part('pt-2', 2, '31')]))), []);
    assert.match(problems(input(op('op-1', '31', 'agent', [part('pt-1', 1, '31'), part('pt-2', 2, '31')]))).join('\n'), /steps\[2\]\.runBy: only a person splits a criterion/);
  });
});

describe('what the ledger records (ADR 0011, 2026-10-20 amendment)', () => {
  const recorded = build(
    input(
      op('op-1', '31', 'agent', [{ type: 'actor', id: 'act-8', account: 'user', app: null }, { type: 'link', id: 'lk-9', subject: { kind: 'evidence', evidence: 'ev-1', obligation: 'ob-1' }, via: 'operator', actor: 'act-8', at: pb('10:31:00') }]),
      op('op-2', '32', 'person', [confirmation({ at: pb('10:32:00') })]),
      op('op-3', '33', 'agent', [authorization({ at: pb('10:33:00') })]),
      op('op-4', '34', 'person', [{ type: 'risk-accepted', id: 'ra-1', obligation: 'ob-1', actor: 'act-3', scope: 's', reason: 'r', at: pb('10:34:00') }]),
      op('op-5', '35', 'agent', [{ type: 'correction', id: 'co-1', corrects: 'lk-9', action: 'retract', actor: 'act-3', reason: 'Wrong check.', at: pb('10:35:00') }]),
    ),
  );

  test('the writer records runBy on each item an operator step records, never on the actor', () => {
    assert.deepEqual(['lk-9', 'su-1', 'au-1', 'ra-1', 'co-1'].map((id) => byItem(recorded, id).runBy), ['agent', 'person', 'agent', 'person', 'agent']);
    const actor = typed(recorded).find((e) => e.kind === 'actor' && e.id === 'act-8')!;
    assert.equal('runBy' in actor, false);
  });

  test('items from a collection run, and items core derives, carry no runBy', () => {
    for (const e of typed(recorded)) if (!('foundIn' in e) || e.foundIn.step !== 'operator') assert.equal('runBy' in e, false, `${e.seq} ${e.kind}`);
  });

  test("the reader accepts runBy only on an operator step's entries, as person or agent", () => {
    assert.deepEqual(readLedger(serializeLedger(recorded), deps).errors, []);
    const onCollected = readLedger(rewritten(recorded, (e) => { if (e.kind === 'link' && e.id === 'lk-1') e.runBy = 'person'; }), deps);
    assert.deepEqual(onCollected.errors.map((x) => x.kind), ['unexpected-field']);
    const onActor = readLedger(rewritten(recorded, (e) => { if (e.kind === 'actor' && e.id === 'act-8') e.runBy = 'agent'; }), deps);
    assert.deepEqual(onActor.errors.map((x) => x.kind), ['unexpected-field']);
    // unknown is never written: it is how an entry with none reads. Entries that cite this one can't check either.
    const unknownValue = readLedger(rewritten(recorded, (e) => { if (e.kind === 'link' && e.id === 'lk-9') e.runBy = 'unknown'; }), deps);
    assert.deepEqual([unknownValue.errors[0]!.kind, unknownValue.errors[0]!.seq], ['missing-field', byItem(recorded, 'lk-9').seq]);
    assert.ok(unknownValue.errors.slice(1).every((x) => x.kind === 'missing-support'));
  });

  test('an operator entry without runBy reads as unknown, never person', () => {
    const read = readLedger(undeclared(recorded), deps);
    const entries = read.entries as unknown as readonly TypedEntry[];
    const declared = (id: string) => declaredRunBy(entries.find((e) => 'id' in e && e.id === id && e.kind !== 'actor') as never);
    assert.deepEqual(['lk-9', 'su-1', 'au-1', 'ra-1', 'co-1'].map(declared), ['unknown', 'unknown', 'unknown', 'unknown', 'unknown']);
    // One no operator step recorded declares nothing, and isn't unknown either.
    assert.equal(declared('lk-1'), null);
    assert.deepEqual(['lk-9', 'su-1'].map((id) => declaredRunBy(byItem(recorded, id) as never)), ['agent', 'person']);
  });
});

describe('what counts (ADR 0011, 2026-10-20 amendment)', () => {
  const judgmentsAtMerge = (ledger: Ledger) => unresolved(auditorReport(ledger)).obligations.find((o) => o.obligation === 'ob-1')!.judgments;

  test('a confirmation counts only when declared person', () => {
    const person = build(input(op('op-1', '31', 'person', [confirmation()])));
    assert.equal(assessed(person, 'ob-1').dimensions.sufficiency.value, 'human-confirmed-in-scope');
    assert.deepEqual(judgmentsAtMerge(person)[0]!.unmet, []);
    const agent = build(input(op('op-1', '31', 'agent', [confirmation()])));
    assert.equal(assessed(agent, 'ob-1').dimensions.sufficiency.value, 'unknown');
    const [j] = judgmentsAtMerge(agent);
    assert.deepEqual([j!.counts, j!.unmet], [false, ['run-by-not-person']]);
    assert.match(j!.why, /declared that an agent ran the command, not a person/);
  });

  test('a confirmation with no declaration, written before it existed, counts for nothing', () => {
    const read = readLedger(undeclared(build(input(op('op-1', '31', 'agent', [confirmation()])))), deps);
    assert.deepEqual(read.errors, []);
    const [j] = judgmentsAtMerge({ entries: read.entries });
    assert.deepEqual(j!.unmet, ['run-by-not-person']);
    assert.match(j!.why, /no declaration of who ran the command is recorded/);
    // A ledger elsewhere that stored a confirmation as counting: its stored values no longer check, so they are reported, never rewritten.
    const old = readLedger(undeclared(build(input(op('op-1', '31', 'person', [confirmation()])))), deps);
    assert.ok(old.errors.length > 0 && old.errors.every((e) => e.kind === 'missing-support'), JSON.stringify(old.errors));
  });

  test('needs-review and insufficient count whatever the declaration', () => {
    for (const value of ['needs-review', 'insufficient']) {
      for (const runBy of ['person', 'agent'] as const) {
        const ledger = build(input(op('op-1', '31', runBy, [confirmation({ value, coversWholeCriterion: false })])));
        assert.equal(assessed(ledger, 'ob-1').dimensions.sufficiency.value, value, `${value} ${runBy}`);
      }
      const old = readLedger(undeclared(build(input(op('op-1', '31', 'person', [confirmation({ value, coversWholeCriterion: false })])))), deps);
      assert.deepEqual(judgmentsAtMerge({ entries: old.entries })[0]!.unmet, [], value);
    }
  });

  test('an operator authorization counts only when declared person', () => {
    const person = build(input(op('op-1', '31', 'person', [authorization()])));
    assert.equal(assessed(person, 'ob-1').dimensions.authority.value, 'approved-requirement');
    const agent = build(input(op('op-1', '31', 'agent', [authorization()])));
    assert.equal(assessed(agent, 'ob-1').dimensions.authority.value, 'unknown');
    const [a] = required(auditorReport(agent)).obligations.find((o) => o.id === 'ob-1')!.authorizations;
    assert.deepEqual(a!.unmet, ['run-by-not-person']);
    assert.match(a!.why, /declared that an agent ran the command, not a person/);
    const old = readLedger(undeclared(build(input(op('op-1', '31', 'agent', [authorization()])))), deps);
    assert.deepEqual(old.errors, []);
    assert.deepEqual(required(auditorReport({ entries: old.entries })).obligations.find((o) => o.id === 'ob-1')!.authorizations[0]!.unmet, ['run-by-not-person']);
  });

  test('an authorization from a collection run needs no declaration', () => {
    const i = input();
    i.tenant.governed.authorizationRules = [{ id: 'rule-1', via: 'jira-transition:Approved', role: null }];
    i.steps[0].found.splice(i.steps[0].found.findIndex((x: any) => x.id === 'ob-1') + 1, 0, authorization({ via: 'jira-transition:Approved', at: gh('09:31:00') }));
    const ledger = build(i);
    assert.equal(assessed(ledger, 'ob-1').dimensions.authority.value, 'approved-requirement');
    assert.deepEqual(required(auditorReport(ledger)).obligations.find((o) => o.id === 'ob-1')!.authorizations[0]!.unmet, []);
  });

  test('links, risk acceptances, and retractions count whatever the declaration', () => {
    // An agent links a failing run, and an agent retracts it: the failure counts, then stops counting.
    const failing = { ...evidence('ev-9', A, gh('10:25:00')), outcome: 'failure' };
    const link = { type: 'link', id: 'lk-9', subject: { kind: 'evidence', evidence: 'ev-9', obligation: 'ob-1' }, via: 'operator', actor: 'act-3', at: pb('10:31:00') };
    const linked = input(op('op-1', '31', 'agent', [link]));
    linked.steps[1].found.push(failing);
    assert.equal(assessed(build(linked), 'ob-1').dimensions.claim.value, 'reported-failure');
    const retracted = input(op('op-1', '31', 'agent', [link]), op('op-2', '32', 'agent', [{ type: 'correction', id: 'co-1', corrects: 'ev-9', action: 'retract', actor: 'act-3', reason: 'A flake.', at: pb('10:32:00') }]));
    retracted.steps[1].found.push(failing);
    assert.equal(assessed(build(retracted), 'ob-1').dimensions.claim.value, 'reported-pass');
    // A risk acceptance declared agent is stated in question 5 as any other.
    const accepted = build(input(op('op-1', '31', 'agent', [{ type: 'risk-accepted', id: 'ra-1', obligation: 'ob-1', actor: 'act-3', scope: 's', reason: 'r', at: pb('10:31:00') }])));
    assert.deepEqual(unresolved(auditorReport(accepted)).obligations.find((o) => o.obligation === 'ob-1')!.riskAccepted.map((r) => r.id), ['ra-1']);
  });
});

describe('the support check (ADR 0011, 2026-10-20 amendment)', () => {
  /** The latest assessment of ob-1, checked against the entries with the cited item's runBy set by `edit`. */
  const check = (ledger: Ledger, name: keyof SupportedDimensions, id: string, edit: (e: Record<string, unknown>) => void) => {
    const a = assessed(ledger, 'ob-1');
    const entries = structuredClone(ledger.entries) as unknown as Record<string, unknown>[];
    for (const e of entries) if (e.id === id && e.kind !== 'actor') edit(e);
    return supportProblems(a.dimensions, a.revision, entries as unknown as LedgerEntry[]).filter((p) => p.startsWith(name));
  };

  test('the support for human-confirmed-in-scope needs the judgment declared person', () => {
    const ledger = build(input(op('op-1', '31', 'person', [confirmation()])));
    assert.deepEqual(check(ledger, 'sufficiency', 'su-1', () => {}), []);
    assert.match(check(ledger, 'sufficiency', 'su-1', (e) => { e.runBy = 'agent'; }).join('\n'), /declared that a person ran the command/);
    assert.match(check(ledger, 'sufficiency', 'su-1', (e) => delete e.runBy).join('\n'), /declared that a person ran the command/);
  });

  test('the support for approved-requirement through the operator route needs the authorization declared person', () => {
    const ledger = build(input(op('op-1', '31', 'person', [authorization()])));
    assert.deepEqual(check(ledger, 'authority', 'au-1', () => {}), []);
    assert.match(check(ledger, 'authority', 'au-1', (e) => { e.runBy = 'agent'; }).join('\n'), /authority: approved-requirement needs/);
    assert.match(check(ledger, 'authority', 'au-1', (e) => delete e.runBy).join('\n'), /authority: approved-requirement needs/);
  });
});

describe('a ledger written before the declaration (ADR 0011, 2026-10-20 amendment, migration plan)', () => {
  // Shaped on #82's: the author splits, links, confirms, authorizes, accepts a risk, and retracts, and nothing counts.
  const before = build(
    input(
      op('op-1', '31', 'person', [part('pt-1', 1, '31', 'act-7'), part('pt-2', 2, '31', 'act-7')]),
      op('op-2', '32', 'person', [{ type: 'link', id: 'lk-9', subject: { kind: 'evidence', evidence: 'ev-1', obligation: 'pt-1' }, via: 'operator', actor: 'act-7', at: pb('10:32:00') }]),
      op('op-3', '33', 'person', [confirmation({ obligation: 'pt-1', actor: 'act-7', at: pb('10:33:00') })]),
      op('op-4', '34', 'person', [authorization({ obligation: 'pt-1', actor: 'act-7', contentHash: PART, at: pb('10:34:00') })]),
      op('op-5', '35', 'person', [{ type: 'risk-accepted', id: 'ra-1', obligation: 'pt-2', actor: 'act-7', scope: 's', reason: 'r', at: pb('10:35:00') }]),
      op('op-6', '36', 'person', [{ type: 'correction', id: 'co-1', corrects: 'ra-1', action: 'retract', actor: 'act-7', reason: 'Too early.', at: pb('10:36:00') }]),
    ),
  );

  test('a ledger written before the declaration reads, and is appended to, with its operator items unknown', () => {
    const read = readLedger(undeclared(before), deps);
    assert.deepEqual(read.errors, []);
    const entries = read.entries as unknown as readonly TypedEntry[];
    assert.ok(entries.filter((e) => 'foundIn' in e && e.foundIn.step === 'operator' && e.kind !== 'actor').every((e) => declaredRunBy(e as never) === 'unknown'));
    const i = input();
    const appended = appendToLedger(read, { ...i, steps: [{ kind: 'collection', id: 'r-2000', start: '2026-10-12T11:00:00Z', end: '2026-10-12T11:00:01Z', head: A, found: [], unreached: [{ request: 'GET /repos/acme/pay/pulls/42/reviews', result: 'forbidden', status: 403, affects: { kind: 'reviews' } }] }] }, deps);
    assert.ok(appended.length > 0);
    // A part with no declaration still carries the criterion, and the author's acts still count for nothing.
    const after = { entries: [...read.entries, ...appended] };
    assert.deepEqual(required(auditorReport(after)).obligations.map((o) => [o.id, o.splitBy?.runBy]), [['pt-1', 'unknown'], ['pt-2', 'unknown']]);
  });
});

describe('what the reports state (ADR 0011, 2026-10-20 amendment)', () => {
  const evidenceFacts = (r: AuditorReport) => (r.answers.evidenceAtApproval as { facts: EvidenceAtApprovalFacts }).facts;
  /** Five acts, each declared: an agent's link and its retraction by an agent, a confirmation, an agent's authorization, and a person's risk acceptance. */
  const acts = (confirmedBy: RunBy) =>
    input(
      op('op-1', '31', 'agent', [{ type: 'link', id: 'lk-9', subject: { kind: 'evidence', evidence: 'ev-1', obligation: 'ob-1' }, via: 'operator', actor: 'act-3', at: pb('10:31:00') }]),
      op('op-2', '32', confirmedBy, [confirmation({ at: pb('10:32:00') })]),
      op('op-3', '33', 'agent', [authorization({ at: pb('10:33:00') })]),
      op('op-4', '34', 'person', [{ type: 'risk-accepted', id: 'ra-1', obligation: 'ob-1', actor: 'act-3', scope: 's', reason: 'r', at: pb('10:34:00') }]),
      op('op-5', '35', 'agent', [{ type: 'correction', id: 'co-1', corrects: 'lk-9', action: 'retract', actor: 'act-3', reason: 'Wrong check.', at: pb('10:35:00') }]),
    );
  const declared = build(acts('person'));

  test("the reports state each operator act's declaration beside its actor's facts, and nothing for a collection run's item", () => {
    const r = auditorReport(declared);
    const links = evidenceFacts(r).evidence.find((e) => e.id === 'ev-1')!.links;
    assert.deepEqual(links.map((l) => [l.id, l.runBy, l.retracted?.runBy ?? null]), [['lk-ev-1-ob-1', null, null], ['lk-9', 'agent', 'agent']]);
    assert.deepEqual(required(r).obligations.find((o) => o.id === 'ob-1')!.authorizations.map((a) => [a.id, a.runBy]), [['au-1', 'agent']]);
    const atMerge = unresolved(r).obligations.find((o) => o.obligation === 'ob-1')!;
    assert.deepEqual(atMerge.judgments.map((j) => [j.id, j.runBy]), [['su-1', 'person']]);
    assert.deepEqual(atMerge.riskAccepted.map((x) => [x.id, x.runBy]), [['ra-1', 'person']]);
    assert.deepEqual(unresolved(r).retractions.map((x) => [x.id, x.runBy]), [['co-1', 'agent']]);
  });

  test("the Markdown states each declaration next to the act, and the Not audit-grade notice says it is the operator's", () => {
    const md = renderAuditorReport(auditorReport(declared));
    const lineOf = (pattern: RegExp) => md.split('\n').find((l) => pattern.test(l)) ?? assert.fail(`no line matches ${pattern}`);
    assert.match(lineOf(/^\s+- Offered for `ob-1` via "operator", by `act-3`/), /Run by `agent`, as the operator declared it\./);
    assert.match(lineOf(/^\s+- Link retracted by `act-3` \(`co-1`\)/), /Run by `agent`, as the operator declared it\./);
    assert.match(lineOf(/^\s+- `au-1` by `act-3` via "operator"/), /Run by `agent`, as the operator declared it\./);
    assert.match(lineOf(/^\s+- `su-1` by `act-2`|^\s+- `su-1` by `act-3`/), /Run by `person`, as the operator declared it\./);
    assert.match(lineOf(/^- Risk accepted: by `act-3` \(`ra-1`\)/), /Run by `person`, as the operator declared it\./);
    assert.doesNotMatch(lineOf(/^\s+- Offered for `ob-1` via "producer"/), /Run by/);
    assert.match(md, /Whether a person or an agent ran each act is the operator's declaration, which Fieldstation doesn't establish/);
  });

  test('an act recorded before the declaration existed is stated as undeclared, never as a person\'s', () => {
    // Nothing stored may rest on an act with no declaration, or the ledger reads as missing-support: so no confirmation counted.
    const read = readLedger(undeclared(build(acts('agent'))), deps);
    assert.deepEqual(read.errors, []);
    const r = auditorReport({ entries: read.entries });
    assert.deepEqual(unresolved(r).retractions.map((x) => x.runBy), ['unknown']);
    assert.deepEqual(required(r).obligations.find((o) => o.id === 'ob-1')!.authorizations.map((a) => a.runBy), ['unknown']);
    const md = renderAuditorReport(r);
    assert.match(md, /Run by `unknown`: no declaration is recorded, as for any act recorded before Fieldstation asked for one\./);
    assert.doesNotMatch(md, /Run by `person`/);
    assert.match(md, /op-1, op-2, op-3, op-4 and op-5 were recorded before Fieldstation asked for one, so whether a person ran them is unknown/);
  });
});
