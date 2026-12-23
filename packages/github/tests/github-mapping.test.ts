import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import {
  appendToLedger,
  auditorReport,
  buildLedger,
  renderAuditorReport,
  validateCollectedInput,
  type ClaimsPlace,
  type CollectedInput,
  type CollectedItem,
  type CollectionStep,
} from '@fieldstationsh/core';

import { actorDiffersUnrecorded, runProblems } from '../src/collection-log.ts';
import { isDiffRequest, mapResponses, requestsNeeded, trailers, type ActorFor, type Findings, type GitHubResponse } from '../src/github-mapping.ts';
import { noGovernedInputs } from '../src/governed-file.ts';
import { sha256Hex } from '../src/hash.ts';
import { newSteps, newStepsOnly } from '../src/new-steps.ts';
import {
  BOT_USER,
  buildRecording,
  CHANGE,
  HEAD_CHANGE,
  HEAD_SHA,
  LANDED_CHANGE,
  LANDED_SHA,
  MERGE_BASE_SHA,
  page1,
  REVIEWER,
  ROOT,
  type RecordingMode,
} from './fixtures.ts';

const stub = (first = 1): ActorFor => {
  const ids = new Map<string, string>();
  return (who) => {
    const key = who.kind === 'account' ? `account:${who.id}` : `trailer:${who.email ?? who.name}`;
    if (!ids.has(key)) ids.set(key, `act-${ids.size + first}`);
    return ids.get(key)!;
  };
};

const edit = (
  request: string,
  change: (body: any) => unknown,
  status = 200,
  mode: RecordingMode = 'merge',
): Map<string, GitHubResponse> => {
  const r = buildRecording(mode);
  r.set(request, { status, body: change(structuredClone(r.get(request)?.body)) });
  return r;
};

const map = (responses: Map<string, GitHubResponse>, claimPlaces: readonly ClaimsPlace[] = []) =>
  mapResponses(CHANGE, responses, stub(), claimPlaces);

const step = (f: Findings, id: string, time: string): CollectionStep => ({
  kind: 'collection',
  id,
  start: time,
  end: time,
  head: f.head,
  found: f.found,
  unreached: f.unreached,
  ...(f.places.length > 0 ? { places: f.places } : {}),
});

const asInput = (...steps: CollectionStep[]): CollectedInput => ({
  change: CHANGE,
  tenant: { id: 't1', governed: noGovernedInputs },
  steps,
});

const valid = (input: CollectedInput) => {
  const checked = validateCollectedInput(input);
  assert.deepEqual(checked.ok ? [] : checked.problems, []);
};

const ofType = <T extends CollectedItem['type']>(f: Findings, type: T) =>
  f.found.filter((i): i is Extract<CollectedItem, { type: T }> => i.type === type);

const byId = (f: Findings, id: string) => f.found.find((i) => 'id' in i && i.id === id);

const checkRun = {
  id: 9001,
  name: 'e2e',
  head_sha: HEAD_SHA,
  status: 'completed',
  conclusion: 'failure',
  started_at: '2026-12-10T10:00:00Z',
  completed_at: '2026-12-10T10:05:00Z',
  html_url: 'https://github.com/acme/shop/runs/9001',
  app: { slug: 'some-ci' },
  check_suite: { id: 77 },
};
const review = (id: number, state: string, by = REVIEWER) => ({
  id,
  user: by,
  state,
  commit_id: HEAD_SHA,
  submitted_at: '2026-12-10T10:10:00Z',
});

describe('the planner (requestsNeeded)', () => {
  test('asks for the PR first, and nothing else until it has it', () => {
    assert.deepEqual(requestsNeeded(CHANGE, new Map()), [`${ROOT}/pulls/${CHANGE.number}`]);
  });

  test('complete open, merge, and squash recordings need nothing more', () => {
    for (const mode of ['open', 'merge', 'squash'] as const) {
      assert.deepEqual(requestsNeeded(CHANGE, buildRecording(mode)), [], mode);
    }
  });

  test('a full page asks for the next page', () => {
    const r = edit(page1(`pulls/${CHANGE.number}/files`), (files) =>
      Array.from({ length: 100 }, (_, i) => ({ ...files[0], filename: `f${i}` })),
    );
    assert.deepEqual(requestsNeeded(CHANGE, r), [`${ROOT}/pulls/${CHANGE.number}/files?per_page=100&page=2`]);
  });

  test('reads the timeline only when a review was dismissed', () => {
    const r = edit(page1(`pulls/${CHANGE.number}/reviews`), () => [review(1, 'DISMISSED')]);
    assert.deepEqual(requestsNeeded(CHANGE, r), [page1(`issues/${CHANGE.number}/timeline`)]);
  });
});

describe('mapping PRs, check runs, statuses, reviews, and trailers', () => {
  test('a merged PR maps to valid CollectedInput that builds a ledger and auditor report', () => {
    const f = map(buildRecording('merge'));
    const input = asInput(step(f, 'run-000000000001', '2026-12-10T12:00:00Z'));
    valid(input);
    const ledger = buildLedger(input, { sha256Hex, recordedBy: 'test' });
    assert.match(renderAuditorReport(auditorReport(ledger)), /# Auditor report: github\.com\/acme\/shop#12/);
    assert.deepEqual(f.unreached, []);
    assert.deepEqual(f.unrecorded, []);
    assert.deepEqual(f.places, []);
    assert.equal(f.head, HEAD_SHA);
  });

  test('Co-Authored-By trailers are pseudonymized and never leak names or emails into items', () => {
    const f = map(buildRecording('open'));
    const coAuthors = ofType(f, 'participant').filter((p) => p.role === 'co-author');
    assert.equal(coAuthors.length, 1);
    assert.equal(coAuthors[0]!.id, `pa-trailer-${HEAD_SHA}-1`);
    assert.equal(coAuthors[0]!.source, 'commit-trailer');
    const serialized = JSON.stringify(f.found);
    assert.equal(serialized.includes('Pair Dev'), false);
    assert.equal(serialized.includes('pair@example.com'), false);
    assert.equal(serialized.includes('@'), false);
  });

  test("trailers are parsed only from the commit message's last paragraph", () => {
    assert.deepEqual(trailers('Fix\n\nCo-Authored-By: A <a@x.org>\nco-authored-by: B\nSigned-off-by: C <c@x.org>'), [
      { name: 'A', email: 'a@x.org' },
      { name: 'B', email: null },
    ]);
    assert.deepEqual(trailers('Co-Authored-By: A <a@x.org>\n\nBody paragraph'), []);
  });

  test('check runs: unsettled and unknown conclusions go to unrecorded; settled runs map cleanly', () => {
    const withRun = (run: object) =>
      edit(page1(`commits/${HEAD_SHA}/check-runs?filter=all`), (b) => ({ ...b, check_runs: [...b.check_runs, run] }));

    const unsettled = map(withRun({ ...checkRun, status: 'in_progress', conclusion: null }));
    assert.equal(byId(unsettled, 'cr-9001'), undefined);
    assert.deepEqual(unsettled.unrecorded, [{ source: 'check-run', id: '9001', why: 'unsettled', detail: 'in_progress' }]);

    const unknown = map(withRun({ ...checkRun, conclusion: 'brand_new_state' }));
    assert.equal(byId(unknown, 'cr-9001'), undefined);
    assert.deepEqual(unknown.unrecorded, [{ source: 'check-run', id: '9001', why: 'unknown-conclusion', detail: 'brand_new_state' }]);

    const appRun = byId(map(withRun(checkRun)), 'cr-9001') as Extract<CollectedItem, { type: 'evidence' }>;
    assert.deepEqual(appRun.run, { source: 'app-check-run', sha: HEAD_SHA, suite: '77' });
    assert.deepEqual(appRun.producer, { identifiedBy: 'platform', name: 'some-ci', runner: 'unknown' });
  });

  test('commit status contentHash and asserts do not depend on poster pseudonym', () => {
    const post = {
      id: 66,
      state: 'success',
      context: 'ci/external',
      target_url: null,
      url: 'https://api.github.com/repos/acme/shop/statuses/66',
      creator: REVIEWER,
      created_at: '2026-12-10T10:30:00Z',
    };
    const r = edit(page1(`commits/${HEAD_SHA}/statuses`), () => [post]);
    const a = byId(mapResponses(CHANGE, r, stub(1)), 'st-66') as Extract<CollectedItem, { type: 'evidence' }>;
    const b = byId(mapResponses(CHANGE, r, stub(100)), 'st-66') as Extract<CollectedItem, { type: 'evidence' }>;
    assert.notEqual(a.poster, b.poster);
    assert.equal(a.contentHash, b.contentHash);
    assert.equal(a.asserts, b.asserts);
  });

  test('reviews: bots keep verbatim app login; dismissed approvals record review + dismissal', () => {
    const withReviews = (reviews: object[], timeline?: object[]) => {
      const r = edit(page1(`pulls/${CHANGE.number}/reviews`), () => reviews);
      if (timeline !== undefined) r.set(page1(`issues/${CHANGE.number}/timeline`), { status: 200, body: timeline });
      return r;
    };
    const botFindings = map(withReviews([review(1, 'COMMENTED', BOT_USER)]));
    const botRev = byId(botFindings, 'rv-1') as Extract<CollectedItem, { type: 'review' }>;
    assert.deepEqual(byId(botFindings, botRev.reviewer!), {
      type: 'actor',
      id: botRev.reviewer,
      account: 'bot',
      app: BOT_USER.login,
    });

    const dismissedFindings = map(
      withReviews(
        [review(2, 'DISMISSED'), review(3, 'PENDING'), { ...review(4, 'APPROVED'), commit_id: null }],
        [{ event: 'review_dismissed', actor: REVIEWER, created_at: '2026-12-10T10:40:00Z', dismissed_review: { review_id: 2, state: 'approved' } }],
      ),
    );
    valid(asInput(step(dismissedFindings, 'run-000000000001', '2026-12-10T12:00:00Z')));
    assert.equal((byId(dismissedFindings, 'rv-2') as { state: string }).state, 'approved');
    assert.equal((byId(dismissedFindings, 'rv-2-dismissed') as { state: string }).state, 'dismissed');
    assert.deepEqual(dismissedFindings.unrecorded, [{ source: 'review', id: '4', why: 'no-commit', detail: null }]);
  });
});

describe('PR body places collection for governed claims', () => {
  test('omits places when claimPlaces is empty; collects pr-body when enabled', () => {
    const body = '## Claims\n| Claim | Outcome | How shown | Revision |\n|---|---|---|---|';
    const r = buildRecording('open', { body });
    assert.deepEqual(map(r).places, []);
    assert.deepEqual(map(r, ['pr-body']).places, [{ place: 'pr-body', text: body }]);
  });

  test('normalizes null PR body to empty string and refuses non-string PR body', () => {
    const nullBody = buildRecording('open', { body: null });
    assert.deepEqual(map(nullBody, ['pr-body']).places, [{ place: 'pr-body', text: '' }]);

    const badBody = edit(`${ROOT}/pulls/${CHANGE.number}`, (pr) => ({ ...pr, body: 12345 }), 200, 'open');
    assert.throws(() => map(badBody, ['pr-body']), /unexpected GitHub response shape: pr\.body/);
  });

  test('omits places when the PR itself could not be read', () => {
    const responses = new Map<string, GitHubResponse>([[`${ROOT}/pulls/${CHANGE.number}`, { status: 404, body: null }]]);
    const f = mapResponses(CHANGE, responses, stub(), ['pr-body']);
    assert.equal(f.head, null);
    assert.deepEqual(f.places, []);
  });
});

describe('landed commit equivalence via patch-id (merge, squash, rebase, fast-forward)', () => {
  const mergeOf = (f: Findings) => ofType(f, 'merge').map((m) => [m.method, m.relation])[0];
  const otherEdit = (diff: string) => diff.replace('+  return cents;', '+  return cents + 1;');

  test('diff requests are identified cleanly without matching merge-base JSON requests', () => {
    const diffs = [...buildRecording('squash').keys()].filter(isDiffRequest);
    assert.deepEqual(diffs, [HEAD_CHANGE, LANDED_CHANGE]);
    assert.equal(isDiffRequest(`${ROOT}/compare/${MERGE_BASE_SHA}...${HEAD_SHA}?per_page=1`), false);
  });

  test('fast-forward asks for no diffs and records same-commit', () => {
    const r = edit(`${ROOT}/pulls/${CHANGE.number}`, (pr) => ({ ...pr, merge_commit_sha: HEAD_SHA }));
    for (const req of [...r.keys()].filter(isDiffRequest)) r.delete(req);
    assert.deepEqual(requestsNeeded(CHANGE, r), []);
    assert.deepEqual(mergeOf(map(r)), ['fast-forward', 'same-commit']);
  });

  test('merge commit: matching patch-id is patch-equivalent-established; differing is differs-established', () => {
    assert.deepEqual(mergeOf(map(buildRecording('merge'))), ['merge', 'patch-equivalent-established']);
    assert.deepEqual(mergeOf(map(edit(LANDED_CHANGE, otherEdit, 200, 'merge'))), ['merge', 'differs-established']);
  });

  test('squash/rebase single-parent commit: matching patch-id is patch-equivalent-established regardless of commit count', () => {
    assert.deepEqual(mergeOf(map(buildRecording('squash', { commits: 1 }))), ['unknown', 'patch-equivalent-established']);
    assert.deepEqual(mergeOf(map(buildRecording('squash', { commits: 2 }))), ['unknown', 'patch-equivalent-established']);
  });

  test('squash/rebase single-parent commit that differs: differs-established for 1-commit PR, unknown for multi-commit PR', () => {
    const diff1 = edit(LANDED_CHANGE, otherEdit, 200, 'squash');
    diff1.set(`${ROOT}/pulls/${CHANGE.number}`, {
      status: 200,
      body: { ...(diff1.get(`${ROOT}/pulls/${CHANGE.number}`)!.body as object), commits: 1 },
    });
    assert.deepEqual(mergeOf(map(diff1)), ['unknown', 'differs-established']);

    const diff2 = edit(LANDED_CHANGE, otherEdit, 200, 'squash');
    assert.deepEqual(mergeOf(map(diff2)), ['unknown', 'unknown']);
  });

  test('406 too-large diff settles relation as unknown without leaving a merge gap', () => {
    const r = edit(LANDED_CHANGE, () => ({ message: 'Sorry, this diff is unavailable.' }), 406, 'squash');
    const f = map(r);
    assert.deepEqual(mergeOf(f), ['unknown', 'unknown']);
    assert.deepEqual(f.unreached, []);
    assert.equal(f.sources.find((s) => s.request === LANDED_CHANGE)!.result, 'too-large');
  });

  test('cut-off diff (file count mismatch) settles relation as unknown and marks source cut-off', () => {
    const r = edit(`${ROOT}/pulls/${CHANGE.number}`, (pr) => ({ ...pr, changed_files: 2 }), 200, 'squash');
    const f = map(r);
    assert.deepEqual(mergeOf(f), ['unknown', 'unknown']);
    assert.equal(f.sources.find((s) => s.request === HEAD_CHANGE)!.result, 'cut-off');
  });
});

describe('unreached gap handling (unknown is first-class)', () => {
  test('unreadable PR is the only gap and head is null', () => {
    const responses = new Map<string, GitHubResponse>([[`${ROOT}/pulls/${CHANGE.number}`, { status: null, body: null }]]);
    assert.deepEqual(requestsNeeded(CHANGE, responses), []);
    const f = map(responses);
    assert.equal(f.head, null);
    assert.deepEqual(f.found, []);
    assert.deepEqual(f.unreached, [{ request: `${ROOT}/pulls/${CHANGE.number}`, result: 'error', status: null, affects: { kind: 'pr' } }]);
  });

  test('unreadable reviews (403) records forbidden gap', () => {
    const f = map(edit(page1(`pulls/${CHANGE.number}/reviews`), () => ({ message: 'Forbidden' }), 403));
    assert.deepEqual(f.unreached, [
      { request: page1(`pulls/${CHANGE.number}/reviews`), result: 'forbidden', status: 403, affects: { kind: 'reviews' } },
    ]);
  });

  test('unreadable workflow run records check run with event null and an evidence gap', () => {
    const req = `${ROOT}/actions/runs?check_suite_id=9001`;
    const f = map(edit(req, () => null, 403));
    valid(asInput(step(f, 'run-000000000001', '2026-12-10T12:00:00Z')));
    assert.deepEqual((byId(f, 'cr-5001') as { run: unknown }).run, {
      source: 'actions',
      event: null,
      sha: HEAD_SHA,
      suite: '9001',
    });
    assert.deepEqual(f.unreached, [{ request: req, result: 'forbidden', status: 403, affects: { kind: 'evidence', sha: HEAD_SHA } }]);
  });

  test('unreadable head commit omits dependent items and records commit gap', () => {
    const r = edit(`${ROOT}/commits/${HEAD_SHA}`, () => null, 404);
    r.set(page1(`pulls/${CHANGE.number}/reviews`), { status: 200, body: [review(1, 'APPROVED')] });
    const f = map(r);
    valid(asInput(step(f, 'run-000000000001', '2026-12-10T12:00:00Z')));
    assert.deepEqual([ofType(f, 'changed-paths'), ofType(f, 'review'), ofType(f, 'merge')], [[], [], []]);
    assert.deepEqual(f.unreached.map((u) => u.affects), [{ kind: 'commit', sha: HEAD_SHA }]);
    assert.equal(f.head, HEAD_SHA);
  });

  test('commit list shorter than PR commit count marks cut-off and adds participants too-large gap', () => {
    const f = map(edit(`${ROOT}/pulls/${CHANGE.number}`, (pr) => ({ ...pr, commits: 300 })));
    assert.equal(f.sources.find((s) => s.request === page1(`pulls/${CHANGE.number}/commits`))!.result, 'cut-off');
    assert.deepEqual(f.unreached, [
      { request: page1(`pulls/${CHANGE.number}/commits`), result: 'too-large', status: 200, affects: { kind: 'participants' } },
    ]);
  });

  test('failed landed diff omits merge with a merge gap; a later run appends only the merge', () => {
    const failed = edit(LANDED_CHANGE, () => null, 502, 'squash');
    const f1 = map(failed);
    assert.deepEqual(ofType(f1, 'merge'), []);
    assert.deepEqual(f1.unreached, [{ request: LANDED_CHANGE, result: 'error', status: 502, affects: { kind: 'merge' } }]);

    const first = asInput(step(f1, 'run-000000000001', '2026-12-10T12:00:00Z'));
    const ledger = buildLedger(first, { sha256Hex, recordedBy: 'test' });
    const f2 = map(buildRecording('squash'));
    const both = asInput(...first.steps, step(f2, 'run-000000000002', '2026-12-10T13:00:00Z'));
    const appended = appendToLedger(ledger, newStepsOnly(ledger.entries, both, sha256Hex), { sha256Hex, recordedBy: 'test' });
    // Records both the merger's actor (unseen before the merge) and the merge item itself.
    assert.deepEqual(appended.flatMap((e) => ('id' in e ? [e.id] : [])), ['act-3', `mg-${CHANGE.number}`]);
  });

  test('re-collecting with rotated pseudonyms records actor-differs with field names only (zero pseudonyms in log)', () => {
    const r = buildRecording('merge');
    const s1 = step(mapResponses(CHANGE, r, stub(1)), 'run-000000000001', '2026-12-10T12:00:00Z');
    const s2 = step(mapResponses(CHANGE, r, stub(100)), 'run-000000000002', '2026-12-10T13:00:00Z');
    const ledger = buildLedger(asInput(s1), { sha256Hex, recordedBy: 'test' });
    const { actorDiffers } = newSteps(ledger.entries, asInput(s1, s2), sha256Hex);
    assert.deepEqual(
      actorDiffers.map((d) => [d.id, d.fields]).sort(),
      [
        ['mg-12', ['by']],
        ['pa-author', ['actor']],
        [`pa-trailer-${HEAD_SHA}-1`, ['actor']],
      ],
    );
    const unrecorded = actorDiffers.map(actorDiffersUnrecorded);
    assert.equal(JSON.stringify(unrecorded).includes('act-'), false);
    assert.deepEqual(
      runProblems({
        run: { id: 'run-000000000002', start: '2026-12-10T13:00:00Z', end: '2026-12-10T13:00:00Z' },
        change: CHANGE,
        sources: [],
        unrecorded,
        ledger: { outcome: 'appended', entries: 1, reason: null, head: { seq: 1, hash: 'a'.repeat(64) } },
      }).filter((p) => p.includes('unrecorded')),
      [],
    );
  });

  test('excludes Fieldstation own commit status to prevent self-feedback loops', () => {
    const withOwnStatus = edit(
      page1(`commits/${HEAD_SHA}/statuses`),
      (statuses) => [
        ...statuses,
        {
          id: 6001,
          context: 'ci/lint',
          state: 'success',
          created_at: '2026-12-10T10:14:00Z',
          url: `https://api.github.com/repos/acme/shop/statuses/${HEAD_SHA}`,
          target_url: 'https://ci.example.com/lint/1',
          creator: BOT_USER,
        },
        {
          id: 9999,
          context: 'Fieldstation',
          state: 'pending',
          created_at: '2026-12-10T10:15:00Z',
          url: `https://api.github.com/repos/acme/shop/statuses/${HEAD_SHA}`,
          target_url: 'https://github.com/acme/shop/pull/12',
          creator: BOT_USER,
        },
      ],
      200,
      'open',
    );
    const f = map(withOwnStatus);
    assert.equal(f.found.some((i) => 'id' in i && i.id === 'st-9999'), false);
    assert.ok(f.found.some((i) => 'id' in i && i.id === 'st-6001'));

    // Also excludes Fieldstation's own workflow check runs and logs non-SHA review commit_id as no-commit
    const withOwnCheckRun = edit(
      page1(`commits/${HEAD_SHA}/check-runs?filter=all`),
      (body) => ({
        check_runs: [
          ...body.check_runs,
          { ...checkRun, id: 9998, name: 'Fieldstation PR Referee & Brief', conclusion: 'failure' },
        ],
      }),
      200,
      'open',
    );
    withOwnCheckRun.set(page1(`pulls/${CHANGE.number}/reviews`), {
      status: 200,
      body: [{ id: 8888, user: REVIEWER, state: 'APPROVED', commit_id: '', submitted_at: '2026-12-10T10:10:00Z' }],
    });
    const f2 = map(withOwnCheckRun);
    assert.equal(f2.found.some((i) => 'id' in i && i.id === 'cr-9998'), false);
    assert.ok(f2.unrecorded.some((u) => u.source === 'review' && u.id === '8888' && u.why === 'no-commit'));
  });

  test('strips userinfo, query string, and fragment from commit status target_url', () => {
    const withTokenUrl = edit(
      page1(`commits/${HEAD_SHA}/statuses`),
      () => [
        {
          id: 7001,
          context: 'ci/preview',
          state: 'success',
          created_at: '2026-12-10T10:15:00Z',
          url: `https://api.github.com/repos/acme/shop/statuses/${HEAD_SHA}`,
          target_url: 'https://user:secret@ci.example.com/builds/42?token=ghp_1234567890abcdefghij1234567890#frag',
          creator: BOT_USER,
        },
        {
          id: 7002,
          context: 'ci/bad-url',
          state: 'success',
          created_at: '2026-12-10T10:16:00Z',
          url: `https://api.github.com/repos/acme/shop/statuses/${HEAD_SHA}`,
          target_url: 'javascript:alert(1)',
          creator: BOT_USER,
        },
      ],
      200,
      'open',
    );
    const f = map(withTokenUrl);
    const s1 = byId(f, 'st-7001') as Extract<CollectedItem, { type: 'evidence' }>;
    const s2 = byId(f, 'st-7002') as Extract<CollectedItem, { type: 'evidence' }>;
    assert.equal(s1.locator, 'https://ci.example.com/builds/42');
    assert.equal(s2.locator, `https://api.github.com/repos/acme/shop/statuses/${HEAD_SHA}`);
  });

  test('trailers parses CRLF commit messages and runs in linear time on pathological whitespace', () => {
    const crlfMsg = 'Fix checkout\r\n\r\nCo-authored-by: Pair <pair@example.com>\r\n';
    assert.deepEqual(trailers(crlfMsg), [{ name: 'Pair', email: 'pair@example.com' }]);

    const hostile = `Subject\n\nCo-authored-by:${' '.repeat(50_000)}Name <a@b.com>\n`;
    const started = performance.now();
    const parsed = trailers(hostile);
    const elapsedMs = performance.now() - started;
    assert.equal(parsed.length, 1);
    assert.ok(elapsedMs < 200, `expected linear-time trailer parsing, took ${elapsedMs}ms`);
  });

  test('bounds pagination to maxPages and records a cut-off gap', () => {
    const r = buildRecording('open');
    const fullPage = Array.from({ length: 100 }, (_, i) => ({ filename: `src/f${i}.ts`, previous_filename: null }));
    for (let page = 1; page <= 30; page++) {
      r.set(`${ROOT}/pulls/${CHANGE.number}/files?per_page=100&page=${page}`, { status: 200, body: fullPage });
    }
    // Must stop asking for page 31 once maxPages (30) is reached
    assert.equal(
      requestsNeeded(CHANGE, r).some((req) => req.includes('/files?per_page=100&page=31')),
      false,
    );
    const f = map(r);
    const cp = ofType(f, 'changed-paths')[0];
    assert.ok(cp !== undefined);
    assert.equal(cp.complete, false);

    // For check-runs, hitting maxPages records a too-large gap
    const rChecks = buildRecording('open');
    const fullRuns = Array.from({ length: 100 }, (_, i) => ({ ...checkRun, id: 10_000 + i }));
    for (let page = 1; page <= 30; page++) {
      rChecks.set(`${ROOT}/commits/${HEAD_SHA}/check-runs?filter=all&per_page=100&page=${page}`, {
        status: 200,
        body: { check_runs: fullRuns },
      });
    }
    assert.equal(
      requestsNeeded(CHANGE, rChecks).some((req) => req.includes('/check-runs?filter=all&per_page=100&page=31')),
      false,
    );
    const fChecks = map(rChecks);
    assert.ok(fChecks.unreached.some((u) => u.affects.kind === 'evidence' && u.result === 'too-large'));
  });

  test('extracts non-PII commit.verification status/reason, strips signatures/emails, and stays compatible across incremental runs', () => {
    const r = buildRecording('merge');
    const headCommitReq = `${ROOT}/commits/${HEAD_SHA}`;
    const landedCommitReq = `${ROOT}/commits/${LANDED_SHA}`;
    const mergeBaseReq = `${ROOT}/commits/${MERGE_BASE_SHA}`;

    // Verified commit with raw SSH signature & payload containing PII -> only { verified: true, reason: 'valid' } kept
    const headBody = structuredClone(r.get(headCommitReq)!.body as Record<string, any>);
    headBody.commit.verification = {
      verified: true,
      reason: 'VALID',
      signature: '-----BEGIN SSH SIGNATURE-----\nAAAAB3NzaC1yc2EAAAADAQABAAABAQ==\n-----END SSH SIGNATURE-----',
      payload: 'tree 111\nauthor Alice <alice@secret-corp.example> 1700000000 +0000\n',
      verified_at: '2026-12-10T09:00:00Z',
    };
    r.set(headCommitReq, { status: 200, body: headBody });

    // Unverified commit with token-shaped reason -> rejected by containsSecret defense-in-depth, falls back to 'unknown'
    const landedBody = structuredClone(r.get(landedCommitReq)!.body as Record<string, any>);
    landedBody.commit.verification = {
      verified: false,
      reason: 'ghp_1234567890abcdefghijklmnop',
      signature: null,
      payload: null,
    };
    r.set(landedCommitReq, { status: 200, body: landedBody });

    // Merge base commit has no verification property at all -> defaults to unknown/unknown
    const baseBody = structuredClone(r.get(mergeBaseReq)!.body as Record<string, any>);
    delete baseBody.commit.verification;
    r.set(mergeBaseReq, { status: 200, body: baseBody });

    const f = map(r);
    const commits = ofType(f, 'commit');
    assert.deepEqual(commits.find((c) => c.sha === HEAD_SHA)?.verification, { verified: true, reason: 'valid' });
    assert.deepEqual(commits.find((c) => c.sha === LANDED_SHA)?.verification, { verified: false, reason: 'unknown' });
    assert.deepEqual(commits.find((c) => c.sha === MERGE_BASE_SHA)?.verification, { verified: 'unknown', reason: 'unknown' });

    const serialized = JSON.stringify(f.found);
    assert.equal(serialized.includes('BEGIN SSH SIGNATURE'), false);
    assert.equal(serialized.includes('alice@secret-corp.example'), false);
    assert.equal(serialized.includes('ghp_1234567890abcdefghijklmnop'), false);

    const input1 = asInput(step(f, 'run-1', '2026-12-10T10:30:00Z'));
    valid(input1);
    const ledger1 = buildLedger(input1, { sha256Hex, recordedBy: 'test' });

    // Replaying the exact same step ID with matching verification succeeds
    assert.equal(newStepsOnly(ledger1.entries, input1, sha256Hex).steps.length, 0);

    // Replaying the same step ID with altered commit verification must STILL throw
    const r2 = structuredClone(r);
    const expiredHead = structuredClone(r2.get(headCommitReq)!.body as Record<string, any>);
    expiredHead.commit.verification = { verified: false, reason: 'expired_key' };
    r2.set(headCommitReq, { status: 200, body: expiredHead });
    const f2 = map(r2);
    assert.throws(
      () => newStepsOnly(ledger1.entries, asInput(step(f2, 'run-1', '2026-12-10T10:30:00Z')), sha256Hex),
      /already recorded with other content/,
    );

    // Incremental NEW step where GitHub's dynamic verification later changes (e.g. key expired) must NOT throw
    const next = newStepsOnly(ledger1.entries, asInput(step(f2, 'run-2', '2026-12-10T10:40:00Z')), sha256Hex);
    assert.equal(next.steps[0]!.kind === 'collection' && next.steps[0]!.found.some((i) => i.type === 'commit' && i.sha === HEAD_SHA), false);

    // Legacy ledger whose revision entry predates `verification` also stays compatible with new mapped commits
    const legacyInput = structuredClone(input1);
    if (legacyInput.steps[0]!.kind === 'collection') {
      for (const item of legacyInput.steps[0]!.found) {
        if (item.type === 'commit') delete (item as { verification?: unknown }).verification;
      }
    }
    const legacyLedger = buildLedger(legacyInput, { sha256Hex, recordedBy: 'test' });
    const afterLegacy = newStepsOnly(legacyLedger.entries, asInput(step(f, 'run-2', '2026-12-10T10:40:00Z')), sha256Hex);
    assert.equal(afterLegacy.steps[0]!.kind === 'collection' && afterLegacy.steps[0]!.found.some((i) => i.type === 'commit'), false);
  });
});
