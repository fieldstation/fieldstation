import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CiConfigEntry, CollectedInput, EvidenceItem } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { TypedEntry } from '../src/ledger/entries.ts';
import { ciConfigEditOf } from '../src/report/ci-config-edit.ts';
import { A, changedPaths, evidence, gh, mutable, pullRequest, status, workedInput } from './input-builder.ts';

// ADR 0007, Evidence from a workflow the change edits, and its 2026-10-14 and
// 2026-10-15 amendments: question 3 states, for each piece of repo-workflow
// evidence and each piece a governed CI-config entry covers, whether the change it
// ran on edits its CI config against the merge base: a file under
// .github/workflows/ for a repo workflow, and a file an entry's globs match. A
// listed path counts whether or not the list may be cut off; an unlisted one counts
// as unchanged only in a complete list. Anything else is unknown.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const OTHER = 'e0e0'.repeat(10);

/**
 * The worked example with one more piece of evidence and the given lists, all collected in its first run, under
 * the given CI-config entries. `change` edits the input last.
 */
function statementFor(ev: EvidenceItem, lists: readonly ReturnType<typeof changedPaths>[], ciConfig: readonly CiConfigEntry[] = [], change: (input: any) => void = () => {}) {
  const input = mutable(workedInput()) as CollectedInput & { steps: { found: unknown[] }[] };
  (input.tenant.governed as { ciConfig: readonly CiConfigEntry[] }).ciConfig = ciConfig;
  input.steps[0]!.found.splice(4, 0, { type: 'commit', sha: OTHER, tree: '7ee2'.repeat(10), parents: [A], at: gh('09:45:00') }, ...lists, ev);
  change(input);
  const checked = validateCollectedInput(input);
  assert.ok(checked.ok, checked.ok ? '' : JSON.stringify(checked.problems));
  const entries = buildLedger(input, { sha256Hex, recordedBy: 'pilotbook-core-test' }).entries as unknown as readonly TypedEntry[];
  const evidenceEntry = entries.find((e): e is TypedEntry<'evidence'> => e.kind === 'evidence' && e.id === ev.id)!;
  const lists_ = entries.filter((e): e is TypedEntry<'changed-paths'> => e.kind === 'changed-paths');
  return { statement: ciConfigEditOf(evidenceEntry, lists_), lists: lists_, entry: evidenceEntry };
}

const CIRCLECI: CiConfigEntry = { id: 'circleci', covers: { source: 'status', contextPrefix: 'ci/circleci: ' }, paths: ['.circleci/**'] };
const CI_JOBS: CiConfigEntry = { id: 'ci-jobs', covers: { source: 'actions' }, paths: ['tools/ci-jobs/**', '**/package.json'] };

const ev = (run = evidence('ev-9', A, gh('09:50:00')).run): EvidenceItem => ({ ...evidence('ev-9', A, gh('09:50:00')), run });
const paths = (...ps: (string | [string, string])[]) => ps.map((p) => (typeof p === 'string' ? { path: p, previous: null } : { path: p[0], previous: p[1] }));

describe('the CI-config statement for a repo workflow (ADR 0007, 2026-10-14 amendments)', () => {
  test('a listed workflow path is an edit, even in a list that may be cut off', () => {
    const { statement, lists } = statementFor(ev(), [changedPaths('cp-1', A, { complete: false, paths: paths('src/a.ts', '.github/workflows/ci.yml') })]);
    assert.equal(statement?.value, 'edits-ci-config');
    assert.equal(statement?.revision, A);
    assert.deepEqual(statement?.paths, ['.github/workflows/ci.yml']);
    assert.deepEqual(statement?.support, lists.map((e) => ({ seq: e.seq, hash: e.hash })));
  });

  test('a rename touches both paths: out of the workflow directory, or into it, is an edit', () => {
    const out = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths(['ci/old.yml', '.github/workflows/old.yml']) })]).statement;
    assert.equal(out?.value, 'edits-ci-config');
    assert.deepEqual(out?.paths, ['.github/workflows/old.yml']);
    const into = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths(['.github/workflows/new.yml', 'ci/new.yml']) })]).statement;
    assert.equal(into?.value, 'edits-ci-config');
    assert.deepEqual(into?.paths, ['.github/workflows/new.yml']);
  });

  test('a complete list with no workflow path is no edit', () => {
    const { statement } = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths('src/a.ts', '.github/workflows-old/x.yml', 'docs/.github/workflows/y.yml') })]);
    assert.equal(statement?.value, 'no-ci-config-edit');
    assert.deepEqual(statement?.paths, []);
  });

  test('a list that may be cut off, with no workflow path, is unknown, never no edit', () => {
    const { statement } = statementFor(ev(), [changedPaths('cp-1', A, { complete: false, paths: paths('src/a.ts') })]);
    assert.equal(statement?.value, 'unknown');
    assert.match(statement!.why, /may be cut off/);
  });

  test('no list for the revision is unknown, and a list for another revision says nothing about it', () => {
    const none = statementFor(ev(), []).statement;
    assert.equal(none?.value, 'unknown');
    assert.match(none!.why, /No changed paths are recorded for/);
    assert.deepEqual(none?.support, []);
    const other = statementFor(ev(), [changedPaths('cp-1', OTHER, { paths: paths('.github/workflows/ci.yml') })]).statement;
    assert.equal(other?.value, 'unknown');
  });

  test('a list that names a workflow path wins over a complete list that names none', () => {
    const { statement, lists } = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths('src/a.ts') }), changedPaths('cp-2', A, { mergeBase: OTHER, complete: false, paths: paths('.github/workflows/ci.yml') })]);
    assert.equal(statement?.value, 'edits-ci-config');
    assert.deepEqual(statement?.support, lists.slice(1).map((e) => ({ seq: e.seq, hash: e.hash })));
  });

  test("a pull_request run reads its head's paths: the merge it tested used the head's workflow files", () => {
    const { statement } = statementFor(ev(pullRequest(A)), [changedPaths('cp-1', A, { paths: paths('.github/workflows/ci.yml') })]);
    assert.equal(statement?.value, 'edits-ci-config');
    assert.equal(statement?.revision, A);
    assert.match(statement!.why, /pull_request|merge of/);
  });

  test('a run whose commit is unknown is unknown, whatever the lists say', () => {
    const { statement } = statementFor(ev({ source: 'actions', event: 'workflow_dispatch', sha: A, suite: null }), [changedPaths('cp-1', A, { paths: paths('.github/workflows/ci.yml') })]);
    assert.equal(statement?.value, 'unknown');
    assert.equal(statement?.revision, null);
    assert.deepEqual(statement?.paths, []);
  });

  test('evidence from a runner other than a repo workflow gets no statement', () => {
    const external = { ...ev({ source: 'app-check-run', sha: A, suite: null }), producer: { identifiedBy: 'platform' as const, name: 'qa-runner', runner: 'external' as const } };
    assert.equal(statementFor(external, [changedPaths('cp-1', A, { paths: paths('.github/workflows/ci.yml') })]).statement, null);
    const unknownRunner = { ...external, producer: { ...external.producer, runner: 'unknown' as const } };
    assert.equal(statementFor(unknownRunner, []).statement, null);
  });

  test('a status no CI-config entry covers gets no statement: its runner is unknown', () => {
    assert.equal(statementFor(status('st-9', A, gh('09:50:00')), [changedPaths('cp-1', A, { paths: paths('.circleci/config.yml') })]).statement, null);
  });
});

describe('the CI-config statement under governed entries (ADR 0007, 2026-10-15 amendment)', () => {
  test('an entry covering a status prefix gives its statement, and the floor stays with repo workflows', () => {
    const { statement, lists } = statementFor(status('st-9', OTHER, gh('09:50:00')), [changedPaths('cp-1', OTHER, { complete: false, paths: paths('.circleci/config.yml', '.github/workflows/ci.yml') })], [CIRCLECI]);
    assert.deepEqual([statement?.value, statement?.revision, statement?.paths, statement?.entries], ['edits-ci-config', OTHER, ['.circleci/config.yml'], ['circleci']]);
    assert.deepEqual(statement?.support, lists.map((e) => ({ seq: e.seq, hash: e.hash })));
    assert.match(statement!.why, /as its poster states/);
    assert.match(statement!.why, /CI-config entry circleci/);
  });

  test('the prefix is matched literally, from the start of the context', () => {
    const lists = [changedPaths('cp-1', A, { paths: paths('.circleci/config.yml') })];
    const under = (context: string) => statementFor(status('st-9', A, gh('09:50:00'), 'success', 'act-7', context), lists, [CIRCLECI]).statement;
    assert.equal(under('ci/circleci: build')?.value, 'edits-ci-config');
    assert.equal(under('ci/circleci:build'), null);
    assert.equal(under('x ci/circleci: build'), null);
    assert.equal(under('CI/CircleCI: build'), null);
  });

  test("an entry covering Actions runs adds its globs to the workflow directory, and a rename touches both paths", () => {
    const edit = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths('src/a.ts', ['packages/x/package.json', 'packages/x/old.json']) })], [CI_JOBS]).statement;
    assert.deepEqual([edit?.value, edit?.paths, edit?.entries], ['edits-ci-config', ['packages/x/package.json'], ['ci-jobs']]);
    const both = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths('tools/ci-jobs/run.ts', '.github/workflows/ci.yml') })], [CI_JOBS]).statement;
    assert.deepEqual(both?.paths, ['tools/ci-jobs/run.ts', '.github/workflows/ci.yml']);
    const moved = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths(['ci/old.ts', 'tools/ci-jobs/old.ts']) })], [CI_JOBS]).statement;
    assert.deepEqual([moved?.value, moved?.paths], ['edits-ci-config', ['tools/ci-jobs/old.ts']]);
  });

  test('a complete list that misses every glob is no edit, and one that may be cut off is unknown', () => {
    const none = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths('src/a.ts', 'tools/ci-jobs-old/x.ts') })], [CI_JOBS]).statement;
    assert.equal(none?.value, 'no-ci-config-edit');
    assert.match(none!.why, /\.github\/workflows\//);
    assert.match(none!.why, /tools\/ci-jobs\/\*\*/);
    const cut = statementFor(ev(), [changedPaths('cp-1', A, { complete: false, paths: paths('src/a.ts') })], [CI_JOBS]).statement;
    assert.equal(cut?.value, 'unknown');
  });

  test('every covering entry counts: paths add up', () => {
    const more: CiConfigEntry = { id: 'nx', covers: { source: 'actions' }, paths: ['nx.json'] };
    const { statement, entry } = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths('nx.json') })], [CI_JOBS, more]);
    assert.deepEqual(entry.ciConfig, [CI_JOBS, more]);
    assert.deepEqual([statement?.value, statement?.paths, statement?.entries], ['edits-ci-config', ['nx.json'], ['ci-jobs', 'nx']]);
  });

  test("an entry doesn't cover what it doesn't name: Actions entries skip statuses, status entries skip Actions runs", () => {
    const lists = [changedPaths('cp-1', A, { paths: paths('tools/ci-jobs/run.ts', '.circleci/config.yml') })];
    const st = statementFor(status('st-9', A, gh('09:50:00')), lists, [CI_JOBS]);
    assert.deepEqual([st.statement, st.entry.ciConfig], [null, []]);
    const run = statementFor(ev(), lists, [CIRCLECI]);
    assert.deepEqual([run.statement?.value, run.statement?.entries, run.entry.ciConfig], ['no-ci-config-edit', [], []]);
  });

  test("an entry covers an external app's check run never: it names only Actions runs and statuses", () => {
    const external = { ...ev({ source: 'app-check-run', sha: A, suite: null }), producer: { identifiedBy: 'platform' as const, name: 'qa-runner', runner: 'external' as const } };
    assert.equal(statementFor(external, [changedPaths('cp-1', A, { paths: paths('tools/ci-jobs/x.ts') })], [CI_JOBS, { ...CIRCLECI, covers: { source: 'status', contextPrefix: 'q' } }]).statement, null);
  });

  test('a covered status whose commit is unknown is still unknown', () => {
    const { statement } = statementFor(status('st-9', A, gh('09:50:00')), [], [CIRCLECI]);
    assert.deepEqual([statement?.value, statement?.entries], ['unknown', ['circleci']]);
    assert.match(statement!.why, /No changed paths are recorded/);
  });

  test("an entry added by a later governance change doesn't reach evidence already recorded", () => {
    const { statement, entry } = statementFor(ev(), [changedPaths('cp-1', A, { paths: paths('packages/x/package.json') })], [], (input) => {
      input.steps.splice(1, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:05:00Z', governed: { ...structuredClone(input.tenant.governed), version: 'test-2', ciConfig: [CI_JOBS] } });
    });
    assert.deepEqual(entry.ciConfig, []);
    assert.equal(statement?.value, 'no-ci-config-edit');
    assert.match(statement!.why, /It records no CI-config entry, so nothing outside \.github\/workflows\/ is read as its CI config\./);
  });

  test("a recorded entry is rechecked against the evidence's own run: one that doesn't cover it counts for nothing", () => {
    const lists = [changedPaths('cp-1', A, { paths: paths('.circleci/config.yml') })];
    const { entry, lists: recorded } = statementFor(status('st-9', A, gh('09:50:00')), lists, [CIRCLECI]);
    const tampered = { ...entry, ciConfig: [{ ...CIRCLECI, covers: { source: 'status' as const, contextPrefix: 'other/' } }] };
    assert.equal(ciConfigEditOf(tampered, recorded), null);
  });
});
