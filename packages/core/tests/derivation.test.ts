import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { Claim } from '../src/evidence/dimensions.ts';
import type { CollectedInput, EvidenceItem } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import { auditorReport } from '../src/report/auditor-report.ts';
import { renderAuditorReport } from '../src/report/render.ts';
import type { SupportedDimensions, TypedEntry } from '../src/ledger/entries.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { A, BASE, evidence, evidenceLink, gh, mutable, producer, pullRequest, push, type Run, status, type StatusState, workedInput } from './input-builder.ts';

// ADR 0007's derivation rules: where evidence ran, revision applicability by
// commit, which evidence is current, the claim from claims and outcomes, and one
// coherent set of evidence for basis, provenance, and revision. Sufficiency (PR 2)
// and trusted checks (PR 3) are tested with their rules.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const build = (input: CollectedInput) => buildLedger(input, { sha256Hex, recordedBy: 'pilotbook-core-test' });
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const byItem = (ledger: Ledger, id: string) => typed(ledger).find((e) => 'id' in e && e.id === id)!;
const values = (d: SupportedDimensions) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.value])) as Record<keyof SupportedDimensions, string>;

type Ev = { readonly run: Run; readonly outcome?: EvidenceItem['outcome']; readonly identifiedBy?: EvidenceItem['producer']['identifiedBy'] };

/**
 * The worked example with its claims and evidence replaced: each claim by act-7 and each
 * piece of evidence linked to ob-1, in order, all before the approval. The head is A.
 */
function scenario(evs: readonly Ev[], claims: readonly Claim[] = []) {
  const input = mutable(workedInput());
  input.steps[0].found.splice(7, 1, ...claims.map((value, i) => ({ type: 'claim', id: `cl-${i + 1}`, obligation: 'ob-1', actor: 'act-7', value, where: 'pr-body', at: gh(`09:41:0${i}`) })));
  input.steps[1].found = evs.flatMap((e, i): readonly unknown[] => {
    const at = gh(`09:5${i}:00`);
    // A commit status's outcome, name, and producer follow from its post (ADR 0007, 2026-10-15 amendment).
    if (e.run.source === 'status') return [status(`ev-${i + 1}`, e.run.sha, at, e.run.state, 'act-7', e.run.context), evidenceLink(`ev-${i + 1}`, at)];
    const base = evidence(`ev-${i + 1}`, null, at, e.run);
    const item: EvidenceItem = { ...base, outcome: e.outcome ?? 'success', producer: { ...base.producer, identifiedBy: e.identifiedBy ?? 'platform' } };
    return [item, evidenceLink(`ev-${i + 1}`, at)];
  });
  const ledger = build(input);
  const assessment = typed(ledger).filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment' && e.obligation.id === 'ob-1').at(-1)!;
  assert.equal(assessment.revision, A);
  /** The items a dimension's support cites, by ID. */
  const cites = (name: keyof SupportedDimensions) => assessment.dimensions[name].support.map((r) => (ledger.entries[r.seq] as unknown as { id?: string; kind: string }).id ?? ledger.entries[r.seq]!.kind);
  return { ledger, dims: assessment.dimensions, ...values(assessment.dimensions), cites };
}

const OTHER = 'e'.repeat(40);
/** A CircleCI-like commit status post on `sha`. */
const posted = (sha: string, state: StatusState = 'success'): Run => ({ source: 'status', context: 'ci/circleci: test', state, sha });

describe('where evidence ran (ADR 0007)', () => {
  const ranOn = (run: Run) => (byItem(scenario([{ run }]).ledger, 'ev-1') as TypedEntry<'evidence'>).ranOn;

  test('a push run is platform-reported on the pushed commit', () => {
    assert.deepEqual(ranOn(push(A)), { basis: 'platform-reported', sha: A });
  });

  test('a pull_request run is a merge of its head into a base that is not recorded', () => {
    assert.deepEqual(ranOn(pullRequest(A)), { basis: 'merge-of-head', head: A });
  });

  test('a GitHub Actions run with any other trigger is unknown', () => {
    for (const event of ['workflow_dispatch', 'pull_request_target', 'schedule', 'merge_group']) assert.deepEqual(ranOn({ source: 'actions', event, sha: A, suite: null }), { basis: 'unknown' }, event);
  });

  test('a GitHub Actions run whose trigger is not recorded is unknown', () => {
    // ADR 0009: the collector records a check run whose workflow run it can't find, with no trigger, rather than drop it.
    const { ledger } = scenario([{ run: { source: 'actions', event: null, sha: A, suite: null }, outcome: 'failure' }]);
    assert.deepEqual((byItem(ledger, 'ev-1') as TypedEntry<'evidence'>).ranOn, { basis: 'unknown' });
    assert.match(renderAuditorReport(auditorReport(ledger)), /a GitHub Actions run whose trigger isn't recorded/);
  });

  test('a check run from another app is platform-reported on the commit it is attached to', () => {
    assert.deepEqual(ranOn({ source: 'app-check-run', sha: A, suite: null }), { basis: 'platform-reported', sha: A });
  });

  test('a commit status is on the commit its poster states, which the platform does not establish (2026-10-15 amendment)', () => {
    assert.deepEqual(ranOn(posted(A)), { basis: 'poster-stated', sha: A });
    assert.deepEqual(ranOn(posted(BASE, 'failure')), { basis: 'poster-stated', sha: BASE });
  });

  test('evidence with no platform run is unknown', () => {
    assert.deepEqual(ranOn({ source: 'none' }), { basis: 'unknown' });
  });

  test('the evidence entry keeps the run as the platform reported it, next to ranOn', () => {
    const e = byItem(scenario([{ run: pullRequest(A) }]).ledger, 'ev-1') as TypedEntry<'evidence'>;
    assert.deepEqual(e.run, pullRequest(A));
  });
});

describe('revision applicability is by commit, never by tree (ADR 0007)', () => {
  test('match-established exactly when a platform-reported run is on the assessed commit; mismatch-established exactly when a platform-reported run, a merged head, or a poster-stated commit is another commit; else unknown', () => {
    const runs: [string, Run][] = [
      ['push on the head', push(A)],
      ['push elsewhere', push(BASE)],
      ['app check run on the head', { source: 'app-check-run', sha: A, suite: null }],
      ['app check run elsewhere', { source: 'app-check-run', sha: BASE, suite: null }],
      ['pull_request on the head', pullRequest(A)],
      ['pull_request of another head', pullRequest(BASE)],
      ['another trigger on the head', { source: 'actions', event: 'workflow_dispatch', sha: A, suite: null }],
      ['another trigger elsewhere', { source: 'actions', event: 'workflow_dispatch', sha: BASE, suite: null }],
      ['status posted on the head', posted(A)],
      ['status posted elsewhere', posted(BASE)],
      ['no run', { source: 'none' }],
    ];
    for (const [name, run] of runs) {
      const reported = (run.source === 'actions' && run.event === 'push') || run.source === 'app-check-run';
      // A merged head, or a commit a poster states: established only as another commit (2026-10-15 amendment).
      const merged = (run.source === 'actions' && run.event === 'pull_request') || run.source === 'status';
      const sha = run.source === 'none' ? null : run.sha;
      const expected = reported && sha === A ? 'match-established' : (reported || merged) && sha !== A ? 'mismatch-established' : 'unknown';
      assert.equal(scenario([{ run }]).revision, expected, name);
    }
  });

  test("equal trees don't carry evidence across commits", () => {
    const input = mutable(workedInput());
    const tree = input.steps[0].found.find((e: { type: string }) => e.type === 'commit').tree;
    input.steps[1].found.push({ type: 'commit', sha: OTHER, tree, parents: [A], at: producer('10:25:00') });
    input.steps[2].found[0].headAtMerge = OTHER;
    input.steps[1].head = input.steps[2].head = OTHER;
    const last = typed(build(input)).filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment').at(-1)!;
    assert.deepEqual([last.revision, last.dimensions.revision.value], [OTHER, 'mismatch-established']);
  });
});

describe('which evidence counts (ADR 0007)', () => {
  test('an item established as on another commit is not current while any other offered item is', () => {
    assert.equal(scenario([{ run: push(BASE), outcome: 'failure' }, { run: pullRequest(A) }]).claim, 'reported-pass');
    assert.equal(scenario([{ run: pullRequest(BASE), outcome: 'failure' }, { run: { source: 'none' } }]).claim, 'reported-pass');
  });

  test('when every offered item is on another commit, all of them count, and the revision is a mismatch', () => {
    const s = scenario([{ run: push(BASE), outcome: 'failure' }, { run: pullRequest(BASE) }]);
    assert.deepEqual([s.claim, s.revision], ['reported-failure', 'mismatch-established']);
  });

  test('evidence that no link offers counts for nothing', () => {
    const input = mutable(workedInput());
    input.steps[1].found = [{ ...evidence('ev-1', A, gh('09:50:00')), outcome: 'failure' }];
    const last = typed(build(input)).filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment').at(-1)!;
    assert.deepEqual([last.dimensions.claim.value, last.dimensions.basis.value], ['reported-pass', 'assertion-only']);
  });
});

describe("the claim: a check's outcome is a report (ADR 0007, Claim)", () => {
  test('a passing check with no claim is reported-pass, not unaddressed', () => {
    assert.equal(scenario([{ run: push(A) }]).claim, 'reported-pass');
  });

  test("any failure wins: a passing rerun doesn't clear a failure", () => {
    assert.equal(scenario([{ run: push(A), outcome: 'failure' }, { run: push(A) }], ['reported-pass']).claim, 'reported-failure');
  });

  test('a failure whose revision is unknown counts', () => {
    assert.equal(scenario([{ run: push(A) }, { run: pullRequest(A), outcome: 'failure' }]).claim, 'reported-failure');
  });

  test("a cancelled or skipped run counts last: it doesn't outweigh a pass, and a person's blocked claim does", () => {
    assert.equal(scenario([{ run: push(A), outcome: 'other' }]).claim, 'blocked-or-not-assessed');
    assert.equal(scenario([{ run: push(A), outcome: 'other' }, { run: push(A) }]).claim, 'reported-pass');
    assert.equal(scenario([{ run: push(A), outcome: 'other' }], ['reported-pass']).claim, 'reported-pass');
    assert.equal(scenario([{ run: push(A) }], ['blocked-or-not-assessed']).claim, 'blocked-or-not-assessed');
  });

  // Every rule pair that can both match is here: each outcome's condition, in both directions.
  test('each claim value exactly when its condition holds, over every set of claims and current outcomes', () => {
    const subsets = <T>(xs: readonly T[]): T[][] => xs.reduce<T[][]>((acc, x) => [...acc, ...acc.map((s) => [...s, x])], [[]]);
    const claimValues: Claim[] = ['reported-pass', 'reported-failure', 'blocked-or-not-assessed', 'unaddressed'];
    const outcomes: EvidenceItem['outcome'][] = ['success', 'failure', 'other'];
    for (const claims of subsets(claimValues)) {
      for (const outs of subsets(outcomes)) {
        const failure = claims.includes('reported-failure') || outs.includes('failure');
        const blockedClaim = claims.includes('blocked-or-not-assessed');
        const pass = claims.includes('reported-pass') || outs.includes('success');
        const actual = scenario(outs.map((outcome) => ({ run: push(A), outcome })), claims).claim;
        const where = `claims [${claims}], outcomes [${outs}]: ${actual}`;
        assert.equal(actual === 'reported-failure', failure, where);
        assert.equal(actual === 'blocked-or-not-assessed', !failure && (blockedClaim || (!pass && outs.includes('other'))), where);
        assert.equal(actual === 'reported-pass', !failure && !blockedClaim && pass, where);
        assert.equal(actual === 'unaddressed', !failure && !blockedClaim && !pass && !outs.includes('other'), where);
      }
    }
  });

  test('its support cites every claim and item reporting the value, and their links', () => {
    const s = scenario([{ run: push(A), outcome: 'failure' }, { run: push(A) }, { run: pullRequest(A), outcome: 'failure' }], ['reported-failure', 'reported-pass']);
    assert.deepEqual(s.cites('claim').sort(), ['cl-1', 'ev-1', 'ev-3', 'lk-ev-1-ob-1', 'lk-ev-3-ob-1']);
  });
});

describe('basis, provenance, and revision come from one coherent set (ADR 0007)', () => {
  test('the three describe one item, never values taken from different items', () => {
    // Before 0007, provenance came from ev-1 and revision from ev-2.
    const s = scenario([{ run: push(BASE) }, { run: push(A), identifiedBy: 'uploader' }]);
    assert.deepEqual([s.provenance, s.revision], ['claimed', 'match-established']);
  });

  test('the item is picked by revision first: a match, then unknown, then a mismatch', () => {
    const matchFirst = scenario([{ run: pullRequest(A) }, { run: push(A), identifiedBy: 'unknown' }]);
    assert.deepEqual([matchFirst.revision, matchFirst.provenance], ['match-established', 'unknown']);
    const unknownBeforeMismatch = scenario([{ run: push(BASE) }, { run: pullRequest(A), identifiedBy: 'uploader' }]);
    assert.deepEqual([unknownBeforeMismatch.revision, unknownBeforeMismatch.provenance], ['unknown', 'claimed']);
  });

  test('then by provenance: established, then claimed, then unknown', () => {
    assert.equal(scenario([{ run: push(A), identifiedBy: 'unknown' }, { run: push(A), identifiedBy: 'uploader' }]).provenance, 'claimed');
    assert.equal(scenario([{ run: push(A), identifiedBy: 'uploader' }, { run: push(A) }]).provenance, 'established');
  });

  test('then the earliest recorded', () => {
    const s = scenario([{ run: push(A) }, { run: push(A) }]);
    for (const name of ['basis', 'provenance'] as const) assert.deepEqual(s.cites(name), ['ev-1', 'lk-ev-1-ob-1'], name);
    assert.deepEqual(s.cites('revision'), ['revision', 'ev-1', 'lk-ev-1-ob-1']);
  });

  test("each dimension's support cites the items in the set and their links, and an unknown revision cites them too", () => {
    const s = scenario([{ run: push(BASE) }, { run: pullRequest(A) }]);
    assert.equal(s.revision, 'unknown');
    for (const name of ['basis', 'provenance'] as const) assert.deepEqual(s.cites(name), ['ev-2', 'lk-ev-2-ob-1'], name);
    assert.deepEqual(s.cites('revision'), ['revision', 'ev-2', 'lk-ev-2-ob-1']);
  });

  test('with no evidence offered: basis assertion-only with a claim, none without; provenance and revision unknown', () => {
    const claimed = scenario([], ['reported-pass']);
    assert.deepEqual([claimed.basis, claimed.provenance, claimed.revision], ['assertion-only', 'unknown', 'unknown']);
    const nothing = scenario([], ['unaddressed']);
    assert.deepEqual([nothing.basis, nothing.claim], ['none', 'unaddressed']);
  });
});

describe('commit statuses (ADR 0007, 2026-10-15 amendment)', () => {
  test('provenance is claimed: the platform identifies the poster, not what produced the result', () => {
    const s = scenario([{ run: posted(A) }]);
    assert.deepEqual([s.basis, s.provenance, s.revision], ['artifact-with-claim', 'claimed', 'unknown']);
  });

  test('each post is its own item, and any failure wins: a later success on the same context does not clear it', () => {
    const s = scenario([{ run: posted(A, 'pending') }, { run: posted(A, 'failure') }, { run: posted(A, 'pending') }, { run: posted(A, 'success') }]);
    assert.equal(s.claim, 'reported-failure');
    // Every link names an attempt of the same check, so each offers the failure (2026-10-15 amendment, reruns).
    assert.deepEqual(s.cites('claim').sort(), ['ev-2', 'lk-ev-1-ob-1', 'lk-ev-2-ob-1', 'lk-ev-3-ob-1', 'lk-ev-4-ob-1']);
  });

  test('an error is a failure, never ranked below a pass', () => {
    assert.equal(scenario([{ run: posted(A, 'error') }, { run: posted(A) }]).claim, 'reported-failure');
  });

  test("a pending status assessed nothing: it counts last, and isn't dropped", () => {
    const s = scenario([{ run: posted(A, 'pending') }]);
    assert.deepEqual([s.claim, s.basis], ['blocked-or-not-assessed', 'artifact-with-claim']);
    assert.equal(scenario([{ run: posted(A, 'pending') }, { run: posted(A) }]).claim, 'reported-pass');
  });

  test('a status the poster states is on another commit is not current while one on the head is', () => {
    const s = scenario([{ run: posted(BASE, 'failure') }, { run: posted(A) }]);
    assert.deepEqual([s.claim, s.revision], ['reported-pass', 'unknown']);
  });

  test('a push run on the head is picked over a status: a match ranks before unknown', () => {
    const s = scenario([{ run: posted(A) }, { run: push(A) }]);
    assert.deepEqual([s.revision, s.provenance], ['match-established', 'established']);
  });

  test('the evidence entry records its poster; other evidence records null', () => {
    const { ledger } = scenario([{ run: posted(A) }, { run: push(A) }]);
    assert.equal((byItem(ledger, 'ev-1') as TypedEntry<'evidence'>).poster, 'act-7');
    assert.equal((byItem(ledger, 'ev-2') as TypedEntry<'evidence'>).poster, null);
  });
});
