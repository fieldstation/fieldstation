// A small, valid collected input for core tests, shaped like ADR 0003's worked
// example: an AI bot approves the head, CI evidence is collected after the
// approval was recorded, and the PR is squash-merged. Tests clone it and change
// one thing at a time.

import type { CollectedInput, EvidenceItem, SourceTime } from '../src/input/collected.ts';

export const A = 'a1b2'.repeat(10);
export const C = 'c3d4'.repeat(10);
export const BASE = 'ba5e'.repeat(10);
export const OB_HASH = '5e5e'.repeat(16);

export const gh = (hms: string): SourceTime => ({ basis: 'platform-recorded', clock: 'github', time: `2026-10-12T${hms}Z` });
export const jira = (hms: string): SourceTime => ({ basis: 'platform-recorded', clock: 'jira', time: `2026-10-12T${hms}Z` });
export const pb = (hms: string): SourceTime => ({ basis: 'pilotbook-recorded', time: `2026-10-12T${hms}Z` });
export const producer = (hms: string): SourceTime => ({ basis: 'producer-reported', time: `2026-10-12T${hms}Z` });

export function workedInput(): CollectedInput {
  return {
    change: { host: 'github.com', owner: 'acme', repo: 'pay', number: 42 },
    tenant: {
      id: 't1',
      governed: {
        version: 'test-1',
        approval: 'operator-supplied',
        roster: [],
        aiApps: ['coderabbit'],
        automationApps: ['dependabot'],
        prompterSources: [],
        authorizationRules: [],
        sufficiencyRules: [],
        policies: [],
        trustRules: [],
        ciConfig: [],
      },
    },
    steps: [
      {
        kind: 'collection',
        id: 'r-1000',
        start: '2026-10-12T10:00:00Z',
        end: '2026-10-12T10:00:04Z',
        head: A,
        found: [
          { type: 'actor', id: 'act-7', account: 'user', app: null },
          { type: 'actor', id: 'act-9', account: 'bot', app: 'coderabbit' },
          { type: 'participant', id: 'pa-1', role: 'author', actor: 'act-7', source: 'platform', detail: 'PR author', at: gh('09:30:00') },
          { type: 'commit', sha: A, tree: '7ee1'.repeat(10), parents: [BASE], at: producer('09:40:00') },
          { type: 'participant', id: 'pa-2', role: 'co-author', actor: null, source: 'commit-trailer', detail: 'Co-Authored-By: Claude', at: producer('09:40:00') },
          { type: 'link', id: 'lk-1', subject: { kind: 'ticket', system: 'jira', key: 'PAY-17' }, via: 'pr-body', actor: 'act-7', at: gh('09:30:00') },
          {
            type: 'obligation',
            id: 'ob-1',
            source: { system: 'jira', key: 'PAY-17', part: 'criterion 2', contentHash: OB_HASH },
            text: 'Refunds over the limit need a second approver.',
            link: 'lk-1',
            supersedes: null,
            parent: null,
            splitBy: null,
            at: jira('08:00:00'),
          },
          { type: 'claim', id: 'cl-1', obligation: 'ob-1', actor: 'act-7', value: 'reported-pass', where: 'pr-body', at: gh('09:41:00') },
          { type: 'review', id: 'rv-1', reviewer: 'act-9', state: 'approved', commit: A, dismisses: null, dismissedBy: null, at: gh('09:55:00') },
        ],
        unreached: [],
      },
      {
        kind: 'collection',
        id: 'r-1006',
        start: '2026-10-12T10:30:00Z',
        end: '2026-10-12T10:30:05Z',
        head: A,
        found: [
          ...linkedEvidence('ev-1', A, gh('09:50:00')),
          ...linkedEvidence('ev-2', A, gh('10:20:00')),
        ],
        unreached: [],
      },
      {
        kind: 'collection',
        id: 'r-1041',
        start: '2026-10-12T10:41:00Z',
        end: '2026-10-12T10:41:03Z',
        head: A,
        found: [{ type: 'merge', id: 'mg-1', by: 'act-7', headAtMerge: A, landed: C, method: 'squash', relation: 'patch-equivalent-established', at: gh('10:40:00') }],
        unreached: [],
      },
    ],
  };
}

/** How a piece of evidence ran, as the platform reports it (ADR 0007, Where evidence ran). */
export type Run = EvidenceItem['run'];
export const push = (sha: string, suite: string | null = null): Run => ({ source: 'actions', event: 'push', sha, suite });
export const pullRequest = (sha: string, suite: string | null = null): Run => ({ source: 'actions', event: 'pull_request', sha, suite });

/** A check run, offered for nothing until a link names it (ADR 0006). A SHA means a push run on it. */
export function evidence(id: string, sha: string | null, at: SourceTime, run: Run = sha === null ? { source: 'none' } : push(sha)) {
  return {
    type: 'evidence' as const,
    id,
    kind: 'check-run' as const,
    name: `check ${id}`,
    outcome: 'success' as const,
    asserts: 'The test suite passed.',
    run,
    producer: { identifiedBy: 'platform' as const, name: 'github-actions', runner: 'repo-workflow' as const },
    poster: null,
    locator: `https://github.com/acme/pay/runs/${id}`,
    contentHash: 'abcd'.repeat(16),
    at,
  };
}

/** A commit status's state as GitHub reports it, and the outcome it gives (ADR 0007, 2026-10-15 amendment). */
export type StatusState = 'success' | 'failure' | 'error' | 'pending';
const statusOutcome = { success: 'success', failure: 'failure', error: 'failure', pending: 'other' } as const;

/** One commit status post on `sha`, posted by `poster` under `context`. Offered for nothing until a link names it. */
export function status(id: string, sha: string, at: SourceTime, state: StatusState = 'success', poster: string | null = 'act-7', context = 'ci/circleci: test') {
  return {
    type: 'evidence' as const,
    id,
    kind: 'commit-status' as const,
    name: context,
    outcome: statusOutcome[state],
    asserts: 'The test job passed.',
    run: { source: 'status' as const, context, state, sha },
    producer: { identifiedBy: 'uploader' as const, name: context, runner: 'unknown' as const },
    poster,
    locator: `https://api.github.com/repos/acme/pay/statuses/${sha}#${id}`,
    contentHash: 'abcd'.repeat(16),
    at,
  };
}

/** A link offering evidence for an obligation, made by the evidence itself, at the evidence's time. */
export function evidenceLink(evidenceId: string, at: SourceTime, obligation = 'ob-1') {
  return { type: 'link' as const, id: `lk-${evidenceId}-${obligation}`, subject: { kind: 'evidence' as const, evidence: evidenceId, obligation }, via: 'producer', actor: null, at };
}

/** A check run and the links that offer it for each obligation. */
export function linkedEvidence(id: string, sha: string | null, at: SourceTime, obligations: readonly string[] = ['ob-1']) {
  return [evidence(id, sha, at), ...obligations.map((o) => evidenceLink(id, at, o))];
}

/** A deep, mutable copy for tests that break one thing. */
export function mutable(input: CollectedInput): any {
  return structuredClone(input);
}

/** The paths a head revision changes against its merge base, as the platform's comparison lists them (ADR 0007, 2026-10-14 amendment). */
export function changedPaths(id: string, revision: string, over: Record<string, unknown> = {}) {
  return {
    type: 'changed-paths' as const,
    id,
    revision,
    mergeBase: BASE,
    source: 'platform-api' as const,
    complete: true,
    paths: [{ path: 'src/refunds.ts', previous: null }],
    at: { basis: 'unknown' as const },
    ...over,
  };
}
