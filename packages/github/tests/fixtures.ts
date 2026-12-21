// Shared synthetic GitHub PR recordings and network stand-in for packages/github tests.

import assert from 'node:assert/strict';

import type { ChangeId, Governance } from '@fieldstationsh/core';

import type { CollectDeps } from '../src/collect.ts';
import type { GitHubResponse } from '../src/github-mapping.ts';
import { apiRoot, type Fetch } from '../src/github-request.ts';
import { noGovernedInputs } from '../src/governed-file.ts';

export const CHANGE: ChangeId = { host: 'github.com', owner: 'acme', repo: 'shop', number: 12 };
export const ROOT = `GET /repos/${CHANGE.owner}/${CHANGE.repo}`;

export const BASE_SHA = '1111111111111111111111111111111111111111';
export const MERGE_BASE_SHA = '2222222222222222222222222222222222222222';
export const HEAD_SHA = '3333333333333333333333333333333333333333';
export const FIRST_PARENT_SHA = '4444444444444444444444444444444444444444';
export const LANDED_SHA = '5555555555555555555555555555555555555555';
export const TREE_SHA = '6666666666666666666666666666666666666666';

export const AUTHOR = { id: 101, login: 'alice-author', type: 'User' };
export const REVIEWER = { id: 202, login: 'bob-reviewer', type: 'User' };
export const MERGER = { id: 303, login: 'carol-merger', type: 'User' };
export const BOT_USER = { id: 404, login: 'reviewbot[bot]', type: 'Bot' };

export const SAMPLE_DIFF = [
  'diff --git a/src/checkout.ts b/src/checkout.ts',
  'index 1111111..2222222 100644',
  '--- a/src/checkout.ts',
  '+++ b/src/checkout.ts',
  '@@ -1,2 +1,3 @@',
  ' export function total(cents: number): number {',
  '-  return cents;',
  '+  if (cents < 0) throw new Error("negative");',
  '+  return cents;',
  ' }',
  '',
].join('\n');

export const page1 = (path: string) => `${ROOT}/${path}${path.includes('?') ? '&' : '?'}per_page=100&page=1`;
export const HEAD_CHANGE = `${ROOT}/compare/${MERGE_BASE_SHA}...${HEAD_SHA}`;
export const LANDED_CHANGE = `${ROOT}/compare/${FIRST_PARENT_SHA}...${LANDED_SHA}`;

export type RecordingMode = 'open' | 'merge' | 'squash';

export function buildRecording(
  mode: RecordingMode = 'merge',
  opts: { readonly body?: string | null; readonly commits?: number } = {},
): Map<string, GitHubResponse> {
  const merged = mode !== 'open';
  const commitCount = opts.commits ?? (mode === 'squash' ? 2 : 1);
  const landedParents = mode === 'merge' ? [{ sha: FIRST_PARENT_SHA }, { sha: HEAD_SHA }] : [{ sha: FIRST_PARENT_SHA }];
  const commitList = [
    {
      sha: HEAD_SHA,
      commit: {
        message: 'Validate non-negative checkout totals\n\nCo-Authored-By: Pair Dev <pair@example.com>',
        committer: { date: '2026-12-10T10:00:00Z' },
        tree: { sha: TREE_SHA },
      },
      parents: [{ sha: MERGE_BASE_SHA }],
    },
    ...(commitCount > 1
      ? [
          {
            sha: '7777777777777777777777777777777777777777',
            commit: {
              message: 'Add unit test for checkout total',
              committer: { date: '2026-12-10T09:50:00Z' },
              tree: { sha: TREE_SHA },
            },
            parents: [{ sha: MERGE_BASE_SHA }],
          },
        ]
      : []),
  ];

  const responses = new Map<string, GitHubResponse>([
    [
      `${ROOT}/pulls/${CHANGE.number}`,
      {
        status: 200,
        body: {
          number: CHANGE.number,
          state: merged ? 'closed' : 'open',
          merged,
          merge_commit_sha: merged ? LANDED_SHA : null,
          merged_at: merged ? '2026-12-10T11:00:00Z' : null,
          merged_by: merged ? MERGER : null,
          created_at: '2026-12-10T09:00:00Z',
          user: AUTHOR,
          head: { sha: HEAD_SHA },
          base: { sha: BASE_SHA },
          commits: commitCount,
          changed_files: 1,
          body: opts.body === undefined ? 'Fixes checkout total validation.' : opts.body,
        },
      },
    ],
    [page1(`pulls/${CHANGE.number}/reviews`), { status: 200, body: [] }],
    [page1(`pulls/${CHANGE.number}/commits`), { status: 200, body: commitList }],
    [
      page1(`pulls/${CHANGE.number}/files`),
      { status: 200, body: [{ filename: 'src/checkout.ts', previous_filename: null }] },
    ],
    [
      `${ROOT}/compare/${BASE_SHA}...${HEAD_SHA}?per_page=1`,
      { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } },
    ],
    [
      page1(`commits/${HEAD_SHA}/check-runs?filter=all`),
      {
        status: 200,
        body: {
          check_runs: [
            {
              id: 5001,
              name: 'unit-tests',
              head_sha: HEAD_SHA,
              status: 'completed',
              conclusion: 'success',
              completed_at: '2026-12-10T10:15:00Z',
              html_url: 'https://github.com/acme/shop/actions/runs/8001/job/5001',
              app: { slug: 'github-actions' },
              check_suite: { id: 9001 },
            },
          ],
        },
      },
    ],
    [
      `${ROOT}/actions/runs?check_suite_id=9001`,
      { status: 200, body: { workflow_runs: [{ event: 'pull_request' }] } },
    ],
    [page1(`commits/${HEAD_SHA}/statuses`), { status: 200, body: [] }],
    [
      `${ROOT}/commits/${HEAD_SHA}`,
      {
        status: 200,
        body: {
          sha: HEAD_SHA,
          commit: { committer: { date: '2026-12-10T10:00:00Z' }, tree: { sha: TREE_SHA } },
          parents: [{ sha: MERGE_BASE_SHA }],
          files: [{ filename: 'src/checkout.ts' }],
        },
      },
    ],
    [
      `${ROOT}/commits/${MERGE_BASE_SHA}`,
      {
        status: 200,
        body: {
          sha: MERGE_BASE_SHA,
          commit: { committer: { date: '2026-12-09T10:00:00Z' }, tree: { sha: TREE_SHA } },
          parents: [],
          files: [],
        },
      },
    ],
  ]);

  if (merged) {
    responses.set(page1(`commits/${LANDED_SHA}/check-runs?filter=all`), {
      status: 200,
      body: { check_runs: [] },
    });
    responses.set(page1(`commits/${LANDED_SHA}/statuses`), { status: 200, body: [] });
    responses.set(`${ROOT}/commits/${LANDED_SHA}`, {
      status: 200,
      body: {
        sha: LANDED_SHA,
        commit: { committer: { date: '2026-12-10T11:00:00Z' }, tree: { sha: TREE_SHA } },
        parents: landedParents,
        files: [{ filename: 'src/checkout.ts' }],
      },
    });
    responses.set(HEAD_CHANGE, { status: 200, body: SAMPLE_DIFF });
    // Shifted hunk line numbers on landed commit to prove patch-id ignores hunk offsets.
    responses.set(LANDED_CHANGE, {
      status: 200,
      body: SAMPLE_DIFF.replace('@@ -1,2 +1,3 @@', '@@ -25,2 +28,3 @@'),
    });
  }

  return responses;
}

export const USERS = new Map(
  [AUTHOR, REVIEWER, MERGER, BOT_USER].map((u) => [`GET /users/${encodeURIComponent(u.login)}`, { status: 200, body: u }]),
);

export function createNetwork(
  responses: Map<string, GitHubResponse> = buildRecording('merge'),
  extra: (request: string) => { status: number | null; body: unknown; headers?: Record<string, string> } | undefined = () => undefined,
) {
  const sent: string[] = [];
  const fetchFn: Fetch = async (url, init) => {
    assert.equal(init.method, 'GET');
    const request = `GET ${url.slice(apiRoot.length)}`;
    sent.push(request);
    const r: { status: number | null; body: unknown; headers?: Record<string, string> } =
      extra(request) ?? responses.get(request) ?? USERS.get(request) ?? { status: 404, body: { message: 'Not Found' } };
    if (r.status === null) throw new TypeError('fetch failed');
    const headers = r.headers ?? {};
    return {
      status: r.status,
      headers: { get: (n: string) => headers[n.toLowerCase()] ?? headers[n] ?? null },
      text: async () => (typeof r.body === 'string' ? r.body : JSON.stringify(r.body)),
    };
  };
  return { sent, fetchFn };
}

export function createDeps(fetchFn: Fetch, startCounter = 0): CollectDeps {
  let counter = startCounter;
  return {
    now: () => '2026-12-10T12:00:00Z',
    random: () => (++counter).toString(16).padStart(12, '0'),
    fetchFn,
  };
}

export function withRoster(version: string, ...logins: string[]): Governance {
  return {
    ...noGovernedInputs,
    version,
    roster: logins.map((actor) => ({ actor, human: 'yes', ai: 'no', roles: ['maintainer'] })),
  };
}
