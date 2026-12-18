import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput, EvidenceItem, SourceTime } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { attemptKeyOf } from '../src/ledger/attempts.ts';
import { appendToLedger } from '../src/ledger/append.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { SupportedDimensions, TypedEntry } from '../src/ledger/entries.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { supportProblems } from '../src/ledger/support.ts';
import { computeAuditorReport } from '../src/report/compute.ts';
import { renderAuditorReport } from '../src/report/render.ts';
import { A, BASE, evidence, evidenceLink, gh, mutable, OB_HASH, pb, pullRequest, type Run, status, workedInput } from './input-builder.ts';

// ADR 0007, 2026-10-15 amendment (reruns): attempts of one check are keyed by the
// platform, a link offers every attempt of the check it names, any failure still
// wins, and a flake is set aside by retracting the failed attempt with a reason.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const build = (input: CollectedInput) => buildLedger(input, { sha256Hex, recordedBy: 'pilotbook-core-test' });
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];

type Attempt = {
  readonly run: Run;
  readonly outcome?: EvidenceItem['outcome'];
  /** The check's name; statuses are named by their context. */
  readonly name?: string;
  /** The obligations a link names this attempt for. */
  readonly linkedFor?: readonly string[];
  /** Its source time; by default 09:5i:00 on GitHub's clock, in input order. */
  readonly at?: SourceTime;
};

/**
 * The worked example with two criteria, ob-1 and ob-2, and its evidence replaced by these attempts,
 * all before the approval. Each retraction is an operator action by act-7 before the merge. The head is A.
 */
function scenario(attempts: readonly Attempt[], retract: readonly string[] = []) {
  const input = mutable(workedInput());
  const ob1 = input.steps[0].found.find((i: { id?: string }) => i.id === 'ob-1');
  input.steps[0].found.splice(input.steps[0].found.indexOf(ob1) + 1, 0, { ...ob1, id: 'ob-2', source: { ...ob1.source, part: 'criterion 3', contentHash: OB_HASH.replace('5e', '6f') } });
  input.steps[1].found = attempts.flatMap((a, i) => {
    const id = `ev-${i + 1}`;
    const at = a.at ?? gh(`09:5${i}:00`);
    const item =
      a.run.source === 'status'
        ? status(id, a.run.sha, at, a.run.state, 'act-7', a.run.context)
        : { ...evidence(id, null, at, a.run), name: a.name ?? 'unit', outcome: a.outcome ?? 'success' };
    return [item, ...(a.linkedFor ?? []).map((o) => evidenceLink(id, at, o))];
  });
  if (retract.length > 0) {
    input.steps.splice(2, 0, {
      kind: 'operator', runBy: 'person',
      id: 'op-1',
      at: '2026-10-12T10:35:00Z',
      found: retract.map((id, i) => ({ type: 'correction', id: `co-${i + 1}`, corrects: id, action: 'retract', actor: 'act-7', reason: 'A flake: the runner lost its network.', at: pb('10:35:00') })),
    });
  }
  const ledger = build(input);
  const at = (ob: string) => {
    const assessment = typed(ledger).filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment' && e.obligation.id === ob).at(-1)!;
    assert.equal(assessment.revision, A);
    const d = assessment.dimensions;
    /** The items a dimension's support cites, by ID. */
    const cites = (name: keyof SupportedDimensions) => d[name].support.map((r) => (ledger.entries[r.seq] as unknown as { id?: string; kind: string }).id ?? ledger.entries[r.seq]!.kind);
    return { claim: d.claim.value, basis: d.basis.value, dims: d, cites, problems: supportProblems(d, A, ledger.entries) };
  };
  return { ledger, at };
}

const SUITE = '41730001';
const fails = (run: Run, more: Partial<Attempt> = {}): Attempt => ({ run, outcome: 'failure', ...more });
const passes = (run: Run, more: Partial<Attempt> = {}): Attempt => ({ run, outcome: 'success', ...more });
const posted = (state: 'success' | 'failure', sha = A): Run => ({ source: 'status', context: 'ci/circleci: test', state, sha });

describe('attempts of one check (ADR 0007, 2026-10-15 amendment, reruns)', () => {
  test('check runs in the same suite with the same name are attempts of one check', () => {
    assert.equal(attemptKeyOf({ name: 'unit', run: pullRequest(A, SUITE) }), attemptKeyOf({ name: 'unit', run: pullRequest(A, SUITE) }));
  });

  test('the same name in another suite is not an attempt: two workflows can each have a job called build', () => {
    assert.notEqual(attemptKeyOf({ name: 'build', run: pullRequest(A, '1') }), attemptKeyOf({ name: 'build', run: pullRequest(A, '2') }));
  });

  test('another name in the same suite is not an attempt', () => {
    assert.notEqual(attemptKeyOf({ name: 'unit', run: pullRequest(A, SUITE) }), attemptKeyOf({ name: 'e2e', run: pullRequest(A, SUITE) }));
  });

  test('a check run whose suite is not collected is an attempt of nothing else', () => {
    assert.equal(attemptKeyOf({ name: 'unit', run: pullRequest(A, null) }), null);
    assert.equal(attemptKeyOf({ name: 'unit', run: { source: 'app-check-run', sha: A, suite: null } }), null);
  });

  test('an artifact is an attempt of nothing else', () => {
    assert.equal(attemptKeyOf({ name: 'screenshot', run: { source: 'none' } }), null);
  });

  test('statuses with the same context on the same SHA are attempts of one check; on another SHA they are not', () => {
    assert.equal(attemptKeyOf({ name: 'ci/circleci: test', run: posted('failure') }), attemptKeyOf({ name: 'ci/circleci: test', run: posted('success') }));
    assert.notEqual(attemptKeyOf({ name: 'ci/circleci: test', run: posted('success') }), attemptKeyOf({ name: 'ci/circleci: test', run: posted('success', BASE) }));
  });
});

describe('a link offers every attempt (ADR 0007, 2026-10-15 amendment, reruns)', () => {
  test('a link to the passing attempt offers the failed one, and any failure wins', () => {
    const s = scenario([fails(pullRequest(A, SUITE)), passes(pullRequest(A, SUITE), { linkedFor: ['ob-1'] })]).at('ob-1');
    assert.equal(s.claim, 'reported-failure');
    // The failed attempt is cited with the link that offers it, which names the other attempt.
    assert.deepEqual(s.cites('claim'), ['ev-1', 'lk-ev-2-ob-1']);
    assert.deepEqual(s.problems, []);
  });

  test('a linked status offers the failed post with the same context on the same SHA', () => {
    assert.equal(scenario([fails(posted('failure')), passes(posted('success'), { linkedFor: ['ob-1'] })]).at('ob-1').claim, 'reported-failure');
  });

  test('a failure with the same name in another suite is not offered', () => {
    assert.equal(scenario([fails(pullRequest(A, '1')), passes(pullRequest(A, '2'), { linkedFor: ['ob-1'] })]).at('ob-1').claim, 'reported-pass');
  });

  test('a failure whose suite is not collected is not offered', () => {
    assert.equal(scenario([fails(pullRequest(A, null)), passes(pullRequest(A, null), { linkedFor: ['ob-1'] })]).at('ob-1').claim, 'reported-pass');
  });

  test('a status failure on another SHA is not offered', () => {
    assert.equal(scenario([fails(posted('failure', BASE)), passes(posted('success'), { linkedFor: ['ob-1'] })]).at('ob-1').claim, 'reported-pass');
  });

  test('an attempt offered through another attempt only is in the coherent set when it ranks first, and support still checks out', () => {
    // A push run on the head ranks before the pull_request run the link names.
    const s = scenario([passes({ source: 'actions', event: 'push', sha: A, suite: SUITE }), passes(pullRequest(A, SUITE), { linkedFor: ['ob-1'] })]).at('ob-1');
    assert.deepEqual(s.cites('basis'), ['ev-1', 'lk-ev-2-ob-1']);
    assert.equal(s.dims.revision.value, 'match-established');
    assert.deepEqual(s.problems, []);
  });
});

describe('a flake is set aside by retracting the attempt (ADR 0007, 2026-10-15 amendment, reruns)', () => {
  const attempts = [fails(pullRequest(A, SUITE), { linkedFor: ['ob-2'] }), passes(pullRequest(A, SUITE), { linkedFor: ['ob-1'] })];

  test('without a retraction, the failure counts for every obligation either attempt is linked to', () => {
    const s = scenario(attempts);
    assert.deepEqual([s.at('ob-1').claim, s.at('ob-2').claim], ['reported-failure', 'reported-failure']);
  });

  test('a retracted failed attempt stops counting for every obligation', () => {
    const s = scenario(attempts, ['ev-1']);
    assert.deepEqual([s.at('ob-1').claim, s.at('ob-2').claim], ['reported-pass', 'reported-pass']);
    assert.deepEqual([s.at('ob-1').problems, s.at('ob-2').problems], [[], []]);
  });

  test('a link naming the retracted attempt still offers the other attempts: which attempt was linked does not decide what counts', () => {
    const s = scenario(attempts, ['ev-1']).at('ob-2');
    assert.equal(s.claim, 'reported-pass');
    assert.deepEqual(s.cites('claim'), ['ev-2', 'lk-ev-1-ob-2']);
  });

  test('retracting a link withdraws every attempt it offered for that criterion', () => {
    const s = scenario([fails(pullRequest(A, SUITE)), passes(pullRequest(A, SUITE), { linkedFor: ['ob-1'] })], ['lk-ev-2-ob-1']).at('ob-1');
    assert.deepEqual([s.claim, s.basis], ['reported-pass', 'assertion-only']);
  });
});

describe('a check suite is on one commit (ADR 0007, 2026-10-15 amendment, reruns)', () => {
  const withRuns = (runs: readonly Run[]) => {
    const input = mutable(workedInput());
    input.steps[1].found = runs.map((run, i) => evidence(`ev-${i + 1}`, null, gh(`09:5${i}:00`), run));
    return input;
  };

  test('the validator refuses two check runs in one suite on different commits', () => {
    const check = validateCollectedInput(withRuns([pullRequest(A, SUITE), pullRequest(BASE, SUITE)]));
    assert.ok(!check.ok);
    assert.match(check.problems.join('\n'), /run\.suite: check suite 41730001 is on a1b2.*, so a check run in it can't be on ba5e/);
  });

  test('one suite on one commit, or suites not collected, are accepted', () => {
    assert.ok(validateCollectedInput(withRuns([pullRequest(A, SUITE), pullRequest(A, SUITE)])).ok);
    assert.ok(validateCollectedInput(withRuns([pullRequest(A, null), pullRequest(BASE, null)])).ok);
  });

  test('a suite recorded in the ledger stays on its commit when steps are appended', () => {
    const first = mutable(workedInput());
    first.steps[1].found = [evidence('ev-1', null, gh('09:50:00'), pullRequest(A, SUITE))];
    first.steps.splice(2);
    const ledger = build(first);
    const more = mutable(workedInput());
    more.steps = [{ kind: 'collection', id: 'r-2000', start: '2026-10-12T11:00:00Z', end: '2026-10-12T11:00:01Z', head: A, found: [evidence('ev-9', null, gh('10:59:00'), pullRequest(BASE, SUITE))], unreached: [] }];
    assert.throws(() => appendToLedger(ledger, more, { sha256Hex, recordedBy: 'pilotbook-core-test' }), /check suite 41730001 is on a1b2/);
  });
});

describe("question 3 shows a check's attempts together (ADR 0007, 2026-10-15 amendment, reruns)", () => {
  const evidenceFacts = (ledger: Ledger) => {
    const a = computeAuditorReport(ledger).answers.evidenceAtApproval;
    assert.equal(a.status, 'stated');
    return a.status === 'stated' ? a.facts : assert.fail();
  };

  test('attempts are listed in source-time order, whatever order they were recorded in, with unknown times last', () => {
    const { ledger } = scenario([
      fails(pullRequest(A, SUITE), { at: { basis: 'unknown' } }),
      passes(pullRequest(A, SUITE), { at: gh('09:45:00'), linkedFor: ['ob-1'] }),
      fails(pullRequest(A, SUITE), { at: gh('09:40:00') }),
    ]);
    assert.deepEqual(evidenceFacts(ledger).checks.map((c) => c.attempts), [['ev-3', 'ev-2', 'ev-1']]);
  });

  test('items of different checks, and items with no suite, are not grouped', () => {
    const { ledger } = scenario([fails(pullRequest(A, '1')), passes(pullRequest(A, '2'), { linkedFor: ['ob-1'] }), passes(pullRequest(A, null)), passes(pullRequest(A, null))]);
    assert.deepEqual(evidenceFacts(ledger).checks, []);
  });

  test('the rendered report nests the attempts under the check, and shows a retracted attempt with who, when, and why', () => {
    const { ledger } = scenario([fails(pullRequest(A, SUITE), { linkedFor: ['ob-2'] }), passes(pullRequest(A, SUITE), { linkedFor: ['ob-1'] })], ['ev-1']);
    const md = renderAuditorReport(computeAuditorReport(ledger));
    assert.match(md, /^- Check "unit" \(GitHub Actions, check suite 41730001\), 2 attempts in source-time order:\n  - `ev-1`/m);
    assert.match(md, /^    - Retracted by `act-7` \(`co-1`\), at 2026-10-12T10:35:00Z, `pilotbook-recorded` \(entry \d+\)\. Reason: "A flake: the runner lost its network\." From then on, `ev-1` counts for no obligation\./m);
    assert.match(md, /^  - `ev-2`/m);
  });
});
