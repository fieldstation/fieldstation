import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { appendToLedger } from '../src/ledger/append.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { EvidenceSnapshot, TypedEntry } from '../src/ledger/entries.ts';
import { readLedger, serializeLedger } from '../src/ledger/jsonl.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { supportProblems } from '../src/ledger/support.ts';
import { auditorReport, type AuditorReport } from '../src/report/auditor-report.ts';
import { computeHandoffReport } from '../src/report/handoff.ts';
import { A, BASE, changedPaths, gh, mutable, producer, workedInput } from './input-builder.ts';

// Policies (ADR 0006, Policies, and its 2026-10-15 amendment): a governed policy
// whose selector matches a head revision's changed paths creates an obligation
// with authority approved-policy. Core derives the match and the obligation; a
// match stays applicable; a governance change re-records and never drops; and a
// policy obligation counts at an approval by revision, not by time.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const build = (input: CollectedInput) => buildLedger(input, deps);
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const ofKind = <K extends TypedEntry['kind']>(ledger: Ledger, kind: K) => typed(ledger).filter((e): e is TypedEntry<K> => e.kind === kind);
const byId = (ledger: Ledger, id: string) => typed(ledger).find((e) => 'id' in e && e.id === id) as TypedEntry & { id: string };
const H2 = 'b2b2'.repeat(10);

const migrations = { id: 'migrations', version: 'v1', selector: { paths: ['db/migrations/**'] }, text: 'A database owner reviews every migration.' };
const ui = { id: 'ui', version: 'v1', selector: { paths: ['web/**'] }, text: 'Screens are checked at 320px.' };

/** The worked example with the given policies in force and the given list for its head, collected with it. */
function withPolicies(policies: unknown[], list: unknown = changedPaths('cp-1', A, { paths: [{ path: 'db/migrations/0042_refunds.sql', previous: null }] })): any {
  const input = mutable(workedInput());
  input.tenant.governed.policies = structuredClone(policies);
  if (list !== null) input.steps[0].found.splice(4, 0, list);
  return input;
}
const latestSnapshot = (ledger: Ledger, review: string): EvidenceSnapshot =>
  ofKind(ledger, 'snapshot-revised').filter((e) => e.of.id === review).at(-1)?.snapshot ?? (byId(ledger, review) as TypedEntry<'review'>).snapshot!;
const inSnapshot = (s: EvidenceSnapshot) => s.obligations.map((o) => o.obligation.id).sort();

describe('governed policies (validator)', () => {
  test('a policy, and a claim naming the obligation a recorded list makes, are valid', () => {
    const input = withPolicies([migrations]);
    input.steps[0].found.push({ type: 'claim', id: 'cl-9', obligation: 'policy:migrations', actor: 'act-7', value: 'reported-pass', where: 'pr-body', at: gh('09:42:00') });
    const result = validateCollectedInput(input);
    assert.equal(result.ok, true, result.ok ? '' : result.problems.join('\n'));
  });

  const rejects: [string, (i: any) => void, RegExp][] = [
    ['a policy ID with a colon', (i) => { i.tenant.governed.policies[0].id = 'db:migrations'; }, /policies\[0\]\.id: .* letters, digits/],
    ['two policies with one ID', (i) => { i.tenant.governed.policies.push({ ...migrations, version: 'v2' }); }, /policies\[1\]\.id: duplicate policy migrations/],
    ['an unsupported glob', (i) => { i.tenant.governed.policies[0].selector.paths = ['db/{a,b}/**']; }, /selector\.paths\[0\]: .* isn't supported/],
    ['a selector with no paths', (i) => { i.tenant.governed.policies[0].selector.paths = []; }, /selector\.paths: a selector needs at least one glob/],
    ['a selector reading something other than paths', (i) => { i.tenant.governed.policies[0].selector.labels = ['db']; }, /selector\.labels: unexpected field/],
    ['policy text made only of whitespace', (i) => { i.tenant.governed.policies[0].text = '  '; }, /policies\[0\]\.text/],
    ['a claim naming a policy obligation no list has made', (i) => {
      i.steps[0].found.splice(4, 1);
      i.steps[0].found.push({ type: 'claim', id: 'cl-9', obligation: 'policy:migrations', actor: 'act-7', value: 'reported-pass', where: 'pr-body', at: gh('09:42:00') });
    }, /unknown obligation policy:migrations/],
    ['an input item using the prefix core derives IDs with', (i) => { i.steps[0].found.find((x: any) => x.id === 'cl-1').id = 'policy:cl-1'; }, /policy: is the prefix of IDs core derives/],
  ];
  for (const [name, breakIt, problem] of rejects) {
    test(`rejects ${name}`, () => {
      const input = withPolicies([migrations]);
      breakIt(input);
      const result = validateCollectedInput(input);
      assert.equal(result.ok, false);
      if (!result.ok) assert.ok(result.problems.some((p) => problem.test(p)), `expected ${problem}, got:\n${result.problems.join('\n')}`);
    });
  }
});

describe('matching (ADR 0006, Policies)', () => {
  test('a list matching a policy in force records a match, then an approved-policy obligation that cites it', () => {
    const ledger = build(withPolicies([migrations, ui]));
    const [match] = ofKind(ledger, 'policy-match');
    assert.equal(ofKind(ledger, 'policy-match').length, 1);
    assert.equal(match!.id, 'policy:migrations:match:1');
    assert.deepEqual(match!.policy, { id: 'migrations', version: 'v1', contentHash: sha256Hex(migrations.text) });
    assert.equal(match!.revision, A);
    assert.equal(match!.changedPaths.id, 'cp-1');
    assert.deepEqual(match!.paths, ['db/migrations/0042_refunds.sql']);
    const ob = byId(ledger, 'policy:migrations') as TypedEntry<'obligation'>;
    assert.equal(ob.seq, match!.seq + 1);
    assert.deepEqual(ob.source, { system: 'policy', key: 'migrations', part: 'text', contentHash: sha256Hex(migrations.text) });
    assert.equal(ob.text, migrations.text);
    assert.deepEqual([ob.link, ob.supersedes, ob.parent, ob.match?.id], [null, null, null, match!.id]);
    const assessment = ofKind(ledger, 'assessment').filter((e) => e.obligation.id === 'policy:migrations').at(-1)!;
    assert.equal(assessment.dimensions.authority.value, 'approved-policy');
    assert.deepEqual(supportProblems(assessment.dimensions, A, ledger.entries), []);
  });

  test('the governance entry copies each policy in force in full', () => {
    const [governance] = ofKind(build(withPolicies([migrations])), 'governance');
    assert.deepEqual(governance!.policies, [migrations]);
  });

  test('a list matching no policy records nothing', () => {
    const ledger = build(withPolicies([ui]));
    assert.equal(ofKind(ledger, 'policy-match').length, 0);
    assert.equal(byId(ledger, 'policy:ui'), undefined);
  });

  test("a rename matches on its old path, and a cut-off list's match counts", () => {
    const list = changedPaths('cp-1', A, { complete: false, paths: [{ path: 'db/archive/0001.sql', previous: 'db/migrations/0001.sql' }] });
    const [match] = ofKind(build(withPolicies([migrations], list)), 'policy-match');
    assert.deepEqual(match?.paths, ['db/migrations/0001.sql']);
  });

  test('a second matching revision records a match, not a new obligation', () => {
    const input = withPolicies([migrations]);
    input.steps[1].found.unshift(
      { type: 'commit', sha: H2, tree: '7ee2'.repeat(10), parents: [A], at: gh('10:25:00') },
      changedPaths('cp-2', H2, { mergeBase: BASE, paths: [{ path: 'db/migrations/0043_more.sql', previous: null }] }),
    );
    const ledger = build(input);
    assert.deepEqual(ofKind(ledger, 'policy-match').map((m) => [m.id, m.revision]), [['policy:migrations:match:1', A], ['policy:migrations:match:2', H2]]);
    assert.deepEqual(ofKind(ledger, 'obligation').filter((o) => o.source.system === 'policy').map((o) => o.id), ['policy:migrations']);
  });
});

describe('governance changes re-record and never drop (ADR 0006, 2026-10-15 amendment)', () => {
  const change = (input: any, policies: unknown[], index = 1) =>
    input.steps.splice(index, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:10:00Z', governed: { ...structuredClone(input.tenant.governed), policies } });

  test("a matched policy's new text is a new version that supersedes the old, through a new match", () => {
    const input = withPolicies([migrations]);
    change(input, [{ ...migrations, version: 'v2', text: 'A database owner and an SRE review every migration.' }]);
    const ledger = build(input);
    const versions = ofKind(ledger, 'obligation').filter((o) => o.source.system === 'policy');
    assert.deepEqual(versions.map((o) => [o.id, o.supersedes?.id ?? null, o.match?.id]), [
      ['policy:migrations', null, 'policy:migrations:match:1'],
      ['policy:migrations:2', 'policy:migrations', 'policy:migrations:match:2'],
    ]);
    const [, rematch] = ofKind(ledger, 'policy-match');
    assert.equal(rematch!.governance.seq, ofKind(ledger, 'governance')[1]!.seq);
    assert.equal(rematch!.foundIn.step, 'governance');
  });

  test('a removed policy records nothing, and its obligation stays', () => {
    const input = withPolicies([migrations]);
    change(input, []);
    const ledger = build(input);
    assert.equal(ofKind(ledger, 'policy-match').length, 1);
    const last = ofKind(ledger, 'assessment').filter((e) => e.obligation.id === 'policy:migrations').at(-1)!;
    assert.equal(last.dimensions.authority.value, 'approved-policy');
  });

  test('a policy added later matches lists already recorded, going forward: an earlier approval never gains it', () => {
    const input = withPolicies([]);
    change(input, [migrations]);
    const ledger = build(input);
    assert.equal(ofKind(ledger, 'policy-match')[0]?.foundIn.step, 'governance');
    assert.deepEqual(inSnapshot(latestSnapshot(ledger, 'rv-1')), ['ob-1']);
    assert.ok(ofKind(ledger, 'assessment').some((e) => e.obligation.id === 'policy:migrations'));
    assert.ok(byId(ledger, 'mg-1') && (byId(ledger, 'mg-1') as TypedEntry<'merge'>).snapshot.obligations.some((o) => o.obligation.id === 'policy:migrations'));
  });
});

describe('a policy obligation counts by revision (ADR 0006, 2026-10-15 amendment)', () => {
  test('at an approval of the revision it matched', () => {
    assert.deepEqual(inSnapshot(latestSnapshot(build(withPolicies([migrations])), 'rv-1')), ['ob-1', 'policy:migrations']);
  });

  test('not at an approval of a head recorded before the one it matched', () => {
    const input = withPolicies([migrations], null);
    input.steps[0].found.splice(4, 0,
      { type: 'commit', sha: H2, tree: '7ee2'.repeat(10), parents: [A], at: gh('09:58:00') },
      changedPaths('cp-2', H2, { paths: [{ path: 'db/migrations/0043.sql', previous: null }] }),
    );
    const ledger = build(input);
    assert.deepEqual(inSnapshot(latestSnapshot(ledger, 'rv-1')), ['ob-1']);
  });

  test('a list collected after the approval revises its snapshot, since the policy was in force then', () => {
    const input = withPolicies([migrations], null);
    input.steps[1].found.unshift(changedPaths('cp-1', A, { paths: [{ path: 'db/migrations/0042.sql', previous: null }] }));
    const ledger = build(input);
    assert.deepEqual(inSnapshot((byId(ledger, 'rv-1') as TypedEntry<'review'>).snapshot!), ['ob-1']);
    assert.deepEqual(inSnapshot(latestSnapshot(ledger, 'rv-1')), ['ob-1', 'policy:migrations']);
  });
});

describe('the ledger file and appending', () => {
  test('approved-policy without its match is missing support', () => {
    const ledger = build(withPolicies([migrations]));
    const assessment = ofKind(ledger, 'assessment').filter((e) => e.obligation.id === 'policy:migrations').at(-1)!;
    const withoutMatch = { ...assessment.dimensions, authority: { ...assessment.dimensions.authority, support: assessment.dimensions.authority.support.filter((r) => typed(ledger)[r.seq]!.kind !== 'policy-match') } };
    assert.ok(supportProblems(withoutMatch, A, ledger.entries).some((p) => /approved-policy needs/.test(p)));
  });

  test('a ledger with policies round-trips, and appending gives the same entries as building at once', () => {
    const input = withPolicies([migrations]);
    input.steps.splice(1, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:10:00Z', governed: { ...structuredClone(input.tenant.governed), policies: [{ ...migrations, text: 'Changed.' }, ui] } });
    const whole = build(input);
    assert.deepEqual(readLedger(serializeLedger(whole), { sha256Hex }).errors, []);
    for (let k = 1; k < input.steps.length; k++) {
      const first = build({ ...input, steps: input.steps.slice(0, k) });
      const governed = input.steps.slice(0, k).reduce((g: any, st: any) => (st.kind === 'governance' ? st.governed : g), input.tenant.governed);
      const appended = appendToLedger(readLedger(serializeLedger(first), { sha256Hex }), { ...input, tenant: { ...input.tenant, governed }, steps: input.steps.slice(k) }, deps);
      assert.equal(serializeLedger({ entries: [...first.entries, ...appended] }), serializeLedger(whole), `split before step ${k}`);
    }
  });
});

describe('question 2 lists every policy (ADR 0006, 2026-10-15 amendment)', () => {
  const report = (input: CollectedInput) => auditorReport(build(input));
  const facts = (r: AuditorReport, id: string) => r.policies.find((p) => p.id === id)!;
  const noTicket = (input: any) => {
    const found = input.steps[0].found as any[];
    for (const id of ['lk-1', 'ob-1', 'cl-1', 'lk-ev-1-ob-1', 'lk-ev-2-ob-1']) {
      for (const s of input.steps) s.found = s.found?.filter((i: any) => i.id !== id);
    }
    return found;
  };

  test('a matched policy applies, with the revisions it matched; its obligation says where it came from', () => {
    const r = report(withPolicies([migrations, ui]));
    assert.equal(facts(r, 'migrations').applies.value, 'applies');
    assert.deepEqual(facts(r, 'migrations').matched.map((m) => m.revision), [A]);
    assert.equal(facts(r, 'ui').applies.value, 'does-not-apply');
    assert.ok(r.answers.required.status === 'stated');
    const ob = r.answers.required.status === 'stated' ? r.answers.required.facts.obligations.find((o) => o.id === 'policy:migrations') : undefined;
    assert.equal(ob?.policy?.id, 'migrations');
    assert.equal(r.notices.some((n) => (n.id as string) === 'policies-not-evaluated'), false);
  });

  test('a policy whose head has only a list that may be cut off is unknown, never does-not-apply', () => {
    const r = report(withPolicies([ui], changedPaths('cp-1', A, { complete: false })));
    assert.equal(facts(r, 'ui').applies.value, 'unknown');
    assert.match(facts(r, 'ui').applies.why, /may be cut off/);
  });

  test('a head with no list leaves a policy that matched nothing unknown', () => {
    const r = report(withPolicies([ui], null));
    assert.equal(facts(r, 'ui').applies.value, 'unknown');
    assert.match(facts(r, 'ui').applies.why, /no changed paths are recorded/i);
  });

  test('with no ticket, question 2 is none only when every policy is established as not applying', () => {
    const none = withPolicies([ui]);
    noTicket(none);
    assert.equal(report(none).answers.required.status, 'none');
    const unknown = withPolicies([ui], changedPaths('cp-1', A, { complete: false }));
    noTicket(unknown);
    const r = report(unknown);
    assert.equal(r.answers.required.status, 'unknown');
    assert.match(r.answers.required.status === 'unknown' ? r.answers.required.reason : '', /ui/);
  });

  /**
   * Two heads, A then H2, each read by a collection run, and the merge base recorded as a commit after A, as the
   * collector records it (head, then merge base). The merge base is a commit, not a head: no run read it as the PR's.
   */
  const twoHeads = (h2List: unknown, aList: unknown = changedPaths('cp-1', A)) => {
    const input = withPolicies([ui], aList);
    input.steps[0].found.splice(4, 0, { type: 'commit', sha: BASE, tree: '7ee0'.repeat(10), parents: [], at: producer('09:00:00') });
    input.steps[1].head = H2;
    input.steps[1].found.unshift({ type: 'commit', sha: H2, tree: '7ee2'.repeat(10), parents: [A], at: gh('10:10:00') }, ...(h2List === null ? [] : [h2List]));
    input.steps[2].head = H2;
    input.steps[2].found[0].headAtMerge = H2;
    return input;
  };

  test('a head is a commit a collection run read as the PR head: a recorded merge base is not one', () => {
    const input = twoHeads(changedPaths('cp-2', H2));
    const r = report(input);
    assert.equal(facts(r, 'ui').applies.value, 'does-not-apply', facts(r, 'ui').applies.why);
    noTicket(input);
    assert.equal(report(input).answers.required.status, 'none');
  });

  test('a head with no list leaves a policy unknown, naming that head and not the merge base', () => {
    const input = twoHeads(null);
    const why = facts(report(input), 'ui').applies.why;
    assert.equal(facts(report(input), 'ui').applies.value, 'unknown');
    assert.match(why, new RegExp(`No changed paths are recorded for ${H2}\\.`));
    assert.doesNotMatch(why, new RegExp(BASE));
    noTicket(input);
    assert.equal(report(input).answers.required.status, 'unknown');
  });

  test('an earlier head a run read, with no list, leaves a policy unknown, naming it', () => {
    const { value, why } = facts(report(twoHeads(changedPaths('cp-2', H2), null)), 'ui').applies;
    assert.equal(value, 'unknown');
    assert.equal(why, `No changed paths are recorded for ${A}.`);
  });

  test('the handoff report reads heads the same way: a recorded merge base is not a head', () => {
    const input = twoHeads(changedPaths('cp-2', H2));
    input.steps.pop();
    const p = computeHandoffReport(build(input)).policies.find((x) => x.id === 'ui')!;
    assert.equal(p.applies.value, 'does-not-apply', p.applies.why);
  });

  test('a policy withdrawn before the merge still applies, and says it was withdrawn', () => {
    const input = withPolicies([migrations]);
    input.steps.splice(1, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:10:00Z', governed: { ...structuredClone(input.tenant.governed), policies: [] } });
    const f = facts(report(input), 'migrations');
    assert.equal(f.applies.value, 'applies');
    assert.notEqual(f.withdrawn, null);
  });
});
