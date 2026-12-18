import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { validateCollectedInput } from '../src/input/validate.ts';
import { changedPaths, gh, mutable, status, workedInput } from './input-builder.ts';

// Core's validator for collected input: the CLI hands core untrusted data, and
// buildLedger relies on what this checks (full SHAs, UTC times, references to
// items recorded earlier, review times on GitHub's clock). packages/cli's
// fixture-shape.ts is a separate implementation of the same rules, and a cli
// test checks the two agree on every fixture and every break case there.

const byId = (input: any, id: string) => input.steps.flatMap((s: any) => s.found).find((i: any) => i.id === id);

test('a valid input passes and comes back typed', () => {
  const result = validateCollectedInput(workedInput());
  assert.deepEqual(result, { ok: true, input: workedInput() });
});

test('an input with no merge is valid: shadow mode also reads open PRs', () => {
  const input = mutable(workedInput());
  input.steps.pop();
  assert.equal(validateCollectedInput(input).ok, true);
});

test('items after the merge are valid, in the merge run, in a later run, and with a governance change (ADR 0008)', () => {
  const input = mutable(workedInput());
  input.steps[2].found.push({ ...structuredClone(byId(input, 'cl-1')), id: 'cl-9', at: { basis: 'platform-recorded', clock: 'github', time: '2026-10-12T10:40:30Z' } });
  input.steps.push({ kind: 'governance', id: 'gv-9', at: '2026-10-12T10:50:00Z', governed: structuredClone(input.tenant.governed) });
  input.steps.push({ kind: 'collection', id: 'r-9', start: '2026-10-12T11:00:00Z', end: '2026-10-12T11:00:01Z', head: byId(input, 'mg-1').headAtMerge, found: [{ ...structuredClone(byId(input, 'rv-1')), id: 'rv-9', at: { basis: 'platform-recorded', clock: 'github', time: '2026-10-12T10:55:00Z' } }], unreached: [] });
  const result = validateCollectedInput(input);
  assert.equal(result.ok, true, result.ok ? '' : result.problems.join('\n'));
});

test('changed paths for a recorded commit are valid, complete or cut off, with renames (ADR 0007, 2026-10-14 amendment)', () => {
  const input = mutable(workedInput());
  const head = byId(input, 'rv-1').commit;
  input.steps[0].found.splice(4, 0,
    changedPaths('cp-1', head),
    changedPaths('cp-2', head, { source: 'git', complete: false, paths: [{ path: 'ci/old.yml', previous: '.github/workflows/old.yml' }] }),
    changedPaths('cp-3', head, { paths: [] }),
  );
  const result = validateCollectedInput(input);
  assert.equal(result.ok, true, result.ok ? '' : result.problems.join('\n'));
});

test('commit statuses are valid in every state, with a poster or none, on a commit the PR never had (ADR 0007, 2026-10-15 amendment)', () => {
  const input = mutable(workedInput());
  const head = byId(input, 'rv-1').commit;
  input.steps[1].found.push(
    status('st-1', head, gh('09:50:00'), 'pending'),
    status('st-2', head, gh('09:51:00'), 'failure'),
    status('st-3', head, gh('09:52:00'), 'error', 'act-9'),
    status('st-4', head, gh('09:53:00'), 'success', null),
    status('st-5', 'f'.repeat(40), gh('09:54:00')),
  );
  const result = validateCollectedInput(input);
  assert.equal(result.ok, true, result.ok ? '' : result.problems.join('\n'));
});

describe('validateCollectedInput rejects', () => {
  const cases: [string, (i: any) => void, RegExp][] = [
    ['a non-object', (i) => { i.steps = 'nope'; }, /steps: expected an array/],
    ['an unexpected field', (i) => { i.extra = 1; }, /input\.extra: unexpected field/],
    ['an abbreviated SHA', (i) => { byId(i, 'rv-1').commit = 'a1b2a1b'; }, /commit: "a1b2a1b" isn't a full 40-character SHA/],
    ['a misspelled closed value', (i) => { byId(i, 'cl-1').value = 'passed'; }, /value: "passed" is not one of/],
    ['a time without a zone', (i) => { byId(i, 'cl-1').at.time = '2026-10-12T09:41:00'; }, /at\.time: .* isn't a UTC time/],
    ['an impossible date', (i) => { byId(i, 'cl-1').at.time = '2026-02-30T09:41:00Z'; }, /at\.time: .* isn't a UTC time/],
    ['a review of a commit the PR never had', (i) => { byId(i, 'rv-1').commit = 'f'.repeat(40); }, /isn't recorded on the PR/],
    ['a reference to an unknown actor', (i) => { byId(i, 'cl-1').actor = 'act-404'; }, /unknown actor act-404/],
    ['a reference to an unknown obligation', (i) => { byId(i, 'cl-1').obligation = 'ob-404'; }, /unknown obligation ob-404/],
    ['a duplicate item ID', (i) => { byId(i, 'ev-2').id = 'ev-1'; }, /duplicate item ev-1/],
    ['a second merge in the same run', (i) => { i.steps[2].found.push({ ...structuredClone(byId(i, 'mg-1')), id: 'mg-2' }); }, /a second merge: a PR merges once/],
    ['a second merge in a later run', (i) => { i.steps.push({ kind: 'collection', id: 'r-9', start: '2026-10-12T11:00:00Z', end: '2026-10-12T11:00:01Z', head: byId(i, 'mg-1').headAtMerge, found: [{ ...structuredClone(byId(i, 'mg-1')), id: 'mg-2' }], unreached: [] }); }, /a second merge: a PR merges once/],
    ['a missing field', (i) => { delete byId(i, 'ev-1').run; }, /run: missing/],
    ['a trust rule with no statement', (i) => { i.tenant.governed.trustRules = [{ id: 'tr-1', app: 'qa-runner', check: 'e2e' }]; }, /trustRules\[0\]\.statement/],
    ['steps out of recording order', (i) => { i.steps.reverse(); }, /recorded before the previous step/],
    ['a step that ends before it starts', (i) => { i.steps[0].end = '2026-10-12T09:00:00Z'; }, /starts after it ends/],
    ['a same-commit relation on a squash', (i) => { byId(i, 'mg-1').relation = 'same-commit'; }, /same-commit exactly when/],
    ["a review time not on GitHub's clock", (i) => { byId(i, 'rv-1').at = { basis: 'producer-reported', time: '2026-10-12T09:55:00Z' }; }, /platform-recorded on GitHub's clock/],
    ['an operator action recording a review', (i) => { i.steps.splice(1, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:10:00Z', found: [{ ...structuredClone(byId(i, 'rv-1')), id: 'rv-9' }] }); }, /an operator action can't record a review/],
    ['a collection run recording a human judgment', (i) => {
      i.steps[1].found.push({ type: 'sufficiency', id: 'su-1', obligation: 'ob-1', actor: 'act-7', value: 'insufficient', scope: 's', revision: i.steps[0].found[3].sha, reason: 'r', evidence: [], coversWholeCriterion: false, at: { basis: 'platform-recorded', clock: 'github', time: '2026-10-12T10:30:00Z' } });
    }, /comes from an operator action, not a collection run/],
    ['an operator action not timed at the action', (i) => {
      i.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:35:00Z', found: [{ type: 'risk-accepted', id: 'rk-1', obligation: 'ob-1', actor: 'act-7', scope: 's', reason: 'r', at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:34:00Z' } }] });
    }, /pilotbook-recorded at the action's time/],
    ['a dismissal of something that is not an earlier approval', (i) => {
      i.steps[1].found.push({ type: 'review', id: 'rv-2', reviewer: 'act-7', state: 'dismissed', commit: null, dismisses: 'cl-1', dismissedBy: 'act-7', at: { basis: 'platform-recorded', clock: 'github', time: '2026-10-12T10:00:00Z' } });
    }, /no earlier approval cl-1/],
    ['a correction of nothing recorded earlier', (i) => {
      i.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:35:00Z', found: [{ type: 'correction', id: 'co-1', corrects: 'ev-404', action: 'retract', actor: 'act-7', reason: 'r', at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' } }] });
    }, /no earlier item ev-404/],
    ['an app on a user account', (i) => { byId(i, 'act-7').app = 'coderabbit'; }, /only a bot account has an app/],
    ['a PR author not from the platform', (i) => { byId(i, 'pa-1').source = 'pr-body'; }, /the PR author comes from the platform/],
    ['a bad content hash', (i) => { byId(i, 'ob-1').source.contentHash = 'abc'; }, /contentHash: "abc" isn't a 64-character lowercase hex hash/],
    ['a duplicate step ID', (i) => { i.steps[1].id = 'r-1000'; }, /duplicate step r-1000/],
    ['a PR number that is not a positive integer', (i) => { i.change.number = 0; }, /change\.number: expected a positive integer/],
    // ADR 0006.
    ['a reason made only of whitespace', (i) => {
      i.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:35:00Z', found: [{ type: 'correction', id: 'co-1', corrects: 'lk-ev-1-ob-1', action: 'retract', actor: 'act-7', reason: ' \t', at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' } }] });
    }, /a reason made only of whitespace isn't a reason/],
    ['a policy with no selector or text', (i) => { i.tenant.governed.policies = [{ id: 'p-1', version: 'v1' }]; }, /policies\[0\]\.selector: missing/],
    ['a roster entry with no roles', (i) => { i.tenant.governed.roster = [{ actor: 'act-7', human: 'yes', ai: 'no' }]; }, /roster\[0\]\.roles: missing/],
    ['two authorization rules with one ID', (i) => { i.tenant.governed.authorizationRules = [{ id: 'r', via: 'a', role: null }, { id: 'r', via: 'b', role: null }]; }, /duplicate rule r/],
    ['a criterion whose link is to another ticket', (i) => { byId(i, 'lk-1').subject.key = 'PAY-99'; }, /lk-1 isn't an earlier link to jira PAY-17/],
    ['a criterion with no link', (i) => { byId(i, 'ob-1').link = null; }, /ob-1|link: expected a non-empty string/],
    ['a new version with the same text', (i) => {
      i.steps[0].found.splice(7, 0, { ...structuredClone(byId(i, 'ob-1')), id: 'ob-1b', supersedes: 'ob-1' });
    }, /the text hasn't changed since ob-1/],
    ['a split from a collection run', (i) => {
      i.steps[0].found.splice(7, 0, { ...structuredClone(byId(i, 'ob-1')), id: 'ob-1a', link: null, parent: 'ob-1', source: { ...byId(i, 'ob-1').source, part: 'criterion 2a' } });
    }, /a split is an operator action by a person/],
    ['a ticket linked by an operator action', (i) => {
      i.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:35:00Z', found: [{ ...structuredClone(byId(i, 'lk-1')), id: 'lk-9', at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' } }] });
    }, /a ticket is linked on the platform/],
    ['an evidence link to evidence not recorded earlier', (i) => { byId(i, 'lk-ev-1-ob-1').subject.evidence = 'ev-404'; }, /unknown evidence ev-404/],
    ['a governance change with a trust rule naming no check', (i) => {
      i.steps.splice(1, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:10:00Z', governed: { ...structuredClone(i.tenant.governed), trustRules: [{ id: 'tr-1', app: 'qa-runner', statement: 'Hosted outside the repository.' }] } });
    }, /steps\[1\]\.governed\.trustRules\[0\]\.check/],
    // ADR 0007, 2026-10-15 amendment, CI config.
    ['governed inputs with no CI-config section', (i) => { delete i.tenant.governed.ciConfig; }, /governed\.ciConfig: missing/],
    ['two CI-config entries with one ID', (i) => { i.tenant.governed.ciConfig = [{ id: 'c', covers: { source: 'actions' }, paths: ['a/**'] }, { id: 'c', covers: { source: 'actions' }, paths: ['b/**'] }]; }, /ciConfig\[1\]\.id: duplicate entry c/],
    ['a CI-config entry with no globs', (i) => { i.tenant.governed.ciConfig = [{ id: 'c', covers: { source: 'actions' }, paths: [] }]; }, /ciConfig\[0\]\.paths: an entry needs at least one glob/],
    ['a CI-config glob the selector syntax refuses', (i) => { i.tenant.governed.ciConfig = [{ id: 'c', covers: { source: 'actions' }, paths: ['tools/{a,b}/**'] }]; }, /ciConfig\[0\]\.paths\[0\]: "tools\/\{a,b\}\/\*\*": \{ isn't supported/],
    ['a CI-config entry covering an app check run', (i) => { i.tenant.governed.ciConfig = [{ id: 'c', covers: { source: 'app-check-run' }, paths: ['a/**'] }]; }, /ciConfig\[0\]\.covers\.source/],
    ['a CI-config entry covering statuses with an empty prefix', (i) => { i.tenant.governed.ciConfig = [{ id: 'c', covers: { source: 'status', contextPrefix: '' }, paths: ['a/**'] }]; }, /ciConfig\[0\]\.covers\.contextPrefix: expected a non-empty string/],
    ['a CI-config entry covering statuses with no prefix', (i) => { i.tenant.governed.ciConfig = [{ id: 'c', covers: { source: 'status' }, paths: ['a/**'] }]; }, /ciConfig\[0\]\.covers\.contextPrefix: missing/],
    ['a CI-config entry covering Actions runs with a prefix', (i) => { i.tenant.governed.ciConfig = [{ id: 'c', covers: { source: 'actions', contextPrefix: 'ci/' }, paths: ['a/**'] }]; }, /ciConfig\[0\]\.covers\.contextPrefix: unexpected/],
    // ADR 0007, Sufficiency.
    ...([
      ['a judgment naming evidence not recorded earlier', { evidence: ['ev-404'] }, /evidence\[0\]: unknown evidence ev-404/],
      ['a judgment naming one piece of evidence twice', { evidence: ['ev-1', 'ev-1'] }, /ev-1 is named twice/],
      ['a judgment that leaves out whether it covers the whole criterion', { coversWholeCriterion: undefined }, /coversWholeCriterion: missing/],
      ['a judgment whose coverage is not true or false', { coversWholeCriterion: 'yes' }, /coversWholeCriterion: expected true or false/],
    ] as const).map(([name, over, problem]): [string, (i: any) => void, RegExp] => [name, (i) => {
      const judgment = { type: 'sufficiency', id: 'su-1', obligation: 'ob-1', actor: 'act-7', value: 'insufficient', scope: 's', revision: byId(i, 'rv-1').commit, reason: 'r', evidence: ['ev-1'], coversWholeCriterion: true, at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' }, ...over };
      if (judgment.coversWholeCriterion === undefined) delete (judgment as { coversWholeCriterion?: unknown }).coversWholeCriterion;
      i.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:35:00Z', found: [judgment] });
    }, problem]),
    ['two sufficiency rules with one ID', (i) => { i.tenant.governed.sufficiencyRules = [{ id: 's', role: null }, { id: 's', role: 'qa' }]; }, /sufficiencyRules\[1\]\.id: duplicate rule s/],
    ['a sufficiency rule with a route, which only authorization rules have', (i) => { i.tenant.governed.sufficiencyRules = [{ id: 's', via: 'jira', role: null }]; }, /sufficiencyRules\[0\]\.via: unexpected field/],
    // ADR 0007, 2026-10-14 amendment: changed paths.
    ...([
      ['changed paths for a commit the PR never had', { revision: 'f'.repeat(40) }, /revision: commit f+ isn't recorded on the PR/],
      ['an abbreviated merge base', { mergeBase: 'ba5eba5' }, /mergeBase: "ba5eba5" isn't a full 40-character SHA/],
      ['a misspelled source', { source: 'api' }, /source: "api" is not one of/],
      ['a completeness that is not true or false', { complete: 'yes' }, /complete: expected true or false/],
      ['a path listed twice', { paths: [{ path: 'a.ts', previous: null }, { path: 'a.ts', previous: null }] }, /paths\[1\]\.path: a\.ts is listed twice/],
      ['an empty path', { paths: [{ path: '', previous: null }] }, /paths\[0\]\.path: .* isn't a path relative to the repository root/],
      ['an absolute path', { paths: [{ path: '/etc/passwd', previous: null }] }, /paths\[0\]\.path: .* isn't a path relative to the repository root/],
      ['an absolute old path', { paths: [{ path: 'a.ts', previous: '/a.ts' }] }, /paths\[0\]\.previous: .* isn't a path relative to the repository root/],
      ['a path with an unexpected field', { paths: [{ path: 'a.ts', previous: null, status: 'added' }] }, /paths\[0\]\.status: unexpected field/],
    ] as const).map(([name, over, problem]): [string, (i: any) => void, RegExp] => [name, (i) => {
      i.steps[0].found.splice(4, 0, changedPaths('cp-1', byId(i, 'rv-1').commit, over));
    }, problem]),
    // ADR 0007, 2026-10-15 amendment: commit statuses.
    ...([
      ['a status state GitHub does not report', { run: { source: 'status', context: 'ci/circleci: test', state: 'failed', sha: '' } }, /run\.state: "failed" is not one of/],
      ['a status outcome that does not follow from its state', { outcome: 'success', run: { source: 'status', context: 'ci/circleci: test', state: 'error', sha: '' } }, /outcome: the error state gives failure, not success/],
      ['a pending status reported as a success', { outcome: 'success', run: { source: 'status', context: 'ci/circleci: test', state: 'pending', sha: '' } }, /outcome: the pending state gives other, not success/],
      ['a status named other than its context', { name: 'tests' }, /name: a commit status is named by its context/],
      ['a status producer named other than its context', { producer: { identifiedBy: 'uploader', name: 'circleci', runner: 'unknown' } }, /producer\.name: a commit status's producer is named by its context/],
      ['a status producer the platform identifies', { producer: { identifiedBy: 'platform', name: 'ci/circleci: test', runner: 'unknown' } }, /producer\.identifiedBy: a commit status's producer is identified by its uploader, not platform/],
      ['a status runner other than unknown', { producer: { identifiedBy: 'uploader', name: 'ci/circleci: test', runner: 'external' } }, /producer\.runner: a commit status's runner is unknown, not external/],
      ['a status recorded as a check run', { kind: 'check-run' }, /kind: evidence from a commit status is a commit-status, not check-run/],
      ['a status with no context', { run: { source: 'status', state: 'success', sha: '' } }, /run\.context: missing/],
      ['a poster no actor item records', { poster: 'act-404' }, /poster: unknown actor act-404/],
      ['a status with no poster field', { poster: undefined }, /poster: missing/],
    ] as const).map(([name, over, problem]): [string, (i: any) => void, RegExp] => [name, (i) => {
      const item: any = { ...status('st-1', byId(i, 'rv-1').commit, gh('09:50:00')), ...structuredClone(over) };
      if (item.run.sha === '') item.run.sha = byId(i, 'rv-1').commit;
      if (item.poster === undefined) delete item.poster;
      i.steps[1].found.push(item);
    }, problem]),
    ['a commit-status kind on a check run', (i) => { byId(i, 'ev-1').kind = 'commit-status'; }, /kind: only a commit status is a commit-status/],
    ['a poster on evidence other than a commit status', (i) => { byId(i, 'ev-1').poster = 'act-7'; }, /poster: only a commit status has a poster/],
    ['evidence with no poster field', (i) => { delete byId(i, 'ev-1').poster; }, /poster: missing/],
    ['changed paths from an operator action', (i) => {
      i.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:35:00Z', found: [changedPaths('cp-1', byId(i, 'rv-1').commit, { at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' } })] });
    }, /an operator action can't record a changed-paths/],
  ];
  for (const [name, breakIt, problem] of cases) {
    test(name, () => {
      const input = mutable(workedInput());
      breakIt(input);
      const result = validateCollectedInput(input);
      assert.equal(result.ok, false);
      if (result.ok) return;
      assert.ok(result.problems.some((p) => problem.test(p)), `expected a problem matching ${problem}, got:\n${result.problems.join('\n')}`);
    });
  }
});

describe('an operator action is one person\'s act (ADR 0011)', () => {
  const at = { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' };
  const operatorActor = (id = 'act-8') => ({ type: 'actor', id, account: 'user', app: null });
  const link = (actor: string | null = 'act-8', id = 'lk-9') => ({ type: 'link', id, subject: { kind: 'evidence', evidence: 'ev-1', obligation: 'ob-1' }, via: 'operator', actor, at });
  const authorize = (over: Record<string, unknown> = {}) => ({ type: 'authorization', id: 'au-9', obligation: 'ob-1', actor: 'act-8', via: 'operator', contentHash: '5e5e'.repeat(16), at, ...over });
  const part = (id: string, name: string, splitBy: string | null = 'act-8') => ({
    type: 'obligation', id, source: { system: 'jira', key: 'PAY-17', part: name, contentHash: `${name.slice(-1)}0`.repeat(32) }, text: name, link: null, supersedes: null, parent: 'ob-1', splitBy, at,
  });
  /** The worked example with one operator action at 10:35, before the merge run. */
  const withAction = (...found: unknown[]) => {
    const input = mutable(workedInput());
    input.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: at.time, found });
    return input;
  };
  const problems = (input: unknown) => {
    const result = validateCollectedInput(input);
    return result.ok ? [] : result.problems;
  };

  test("an action recording its operator's own actor, then a link, an authorization by the operator route, and a split, all theirs, is valid", () => {
    assert.deepEqual(problems(withAction(operatorActor(), link(), authorize(), part('ob-1a', 'criterion 2a'), part('ob-1b', 'criterion 2b'))), []);
  });
  test('an operator already recorded acts without an actor item', () => {
    assert.deepEqual(problems(withAction(link('act-7'))), []);
  });

  const cases: [string, unknown[], RegExp][] = [
    ['items naming two operators', [operatorActor(), link(), link('act-7', 'lk-10')], /steps\[2\]: an operator action is one person's act, but its items name act-8, act-7/],
    ['an evidence link that names no operator', [link(null)], /steps\[2\]\.found\[0\]\.actor: an operator action names its operator/],
    ["another actor's item in an action", [operatorActor('act-6'), link('act-7')], /found\[0\]\.id: an operator action records only its operator's actor, act-7/],
    ['two actor items in one action', [operatorActor(), operatorActor('act-6'), link()], /an operator action records at most one actor, its operator's/],
    ['an action recording nothing but an actor', [operatorActor()], /found\[0\]: an operator action with nothing but an actor records no act/],
    ["an operator's actor item when the ledger already holds it", [operatorActor('act-7'), link('act-7')], /duplicate item act-7/],
    ['a part with no splitBy', [part('ob-1a', 'criterion 2a', null), part('ob-1b', 'criterion 2b', null)], /found\[0\]\.splitBy: expected a non-empty string/],
    ['a part split by an actor not recorded earlier', [part('ob-1a', 'criterion 2a', 'act-404')], /found\[0\]\.splitBy: unknown actor act-404/],
    ["a part split by someone other than the action's operator", [part('ob-1a', 'criterion 2a', 'act-7'), link()], /one person's act, but its items name act-7, act-8/],
    ['an operator authorization by another route', [operatorActor(), authorize({ via: 'jira-transition:Approved' })], /found\[1\]\.via: an operator action authorizes by the operator route, not jira-transition:Approved/],
  ];
  for (const [name, found, problem] of cases) {
    test(`refused: ${name}`, () => {
      const got = problems(withAction(...found));
      assert.ok(got.some((p) => problem.test(p)), `expected a problem matching ${problem}, got:\n${got.join('\n')}`);
    });
  }

  test('refused: splitBy on an obligation that is not a part', () => {
    const input = mutable(workedInput());
    byId(input, 'ob-1').splitBy = 'act-7';
    assert.ok(problems(input).some((p) => /ob-1|found\[\d+\]\.splitBy: only a part of a split criterion has splitBy/.test(p)), problems(input).join('\n'));
  });
  test('refused: a collected authorization claiming the operator route', () => {
    const input = mutable(workedInput());
    input.steps[0].found.push({ ...authorize({ actor: 'act-7' }), at: { basis: 'platform-recorded', clock: 'jira', time: '2026-10-12T09:00:00Z' } });
    assert.ok(problems(input).some((p) => /via: only an operator action authorizes by the operator route/.test(p)), problems(input).join('\n'));
  });
});
