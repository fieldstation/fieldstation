// From GitHub's REST responses for one PR to a collection run's findings.
// Pure: no network and no clock. `requestsNeeded` names the GET requests a run
// still has to send, given the responses so far; the caller sends them and asks
// again until nothing is needed. `mapResponses` then turns the complete set into
// the run's items, the sources it couldn't read, any enabled claim places read
// from the PR, and the collection log's record of every source and of what went
// unrecorded.
//
// IDs come from platform IDs, so the same fact gets the same ID on every run, and
// only settled facts are recorded. Lists are paged by page number, never by the
// Link header, whose URLs leave the change's repository path that the collection
// log requires.
//
// The landed relation compares patch IDs: the merged head's change, from the
// merge base, against the landed commit's change from its first parent. Both
// diffs are read with GitHub's diff media type, and the merge is recorded only
// once they and the commits it names have been read, so a later run never offers
// it with other content.

import {
  COMMIT_VERIFICATION_REASON_RE,
  UNKNOWN_COMMIT_VERIFICATION,
  canonicalize,
  statusOutcome,
  statusStates,
  type ActorItem,
  type Affects,
  type ChangeId,
  type ClaimsPlace,
  type CollectedItem,
  type CommitVerification,
  type EvidenceItem,
  type LandedRelation,
  type MergeMethod,
  type PlaceRead,
  type ReviewState,
  type SourceTime,
  type StatusState,
  type Unreached,
} from '@fieldstationsh/core';

import type { Source, SourceResult, Unrecorded } from './collection-log.ts';
import { containsSecret } from './config.ts';
import { sha256Hex } from './hash.ts';
import { diffFiles, patchId } from './patch-id.ts';

/** A response as received: its HTTP status (null when none came) and its body, parsed JSON or, for a diff request, the diff's text. */
export type GitHubResponse = { readonly status: number | null; readonly body: unknown };
/** Responses by request (`GET /repos/…`), in the order they were sent. */
export type Responses = ReadonlyMap<string, GitHubResponse>;

/** Whom an actor ID is asked for: a GitHub account, or a co-author a commit trailer names. */
export type Identity =
  | { readonly kind: 'account'; readonly id: number; readonly login: string; readonly type: string }
  | { readonly kind: 'trailer'; readonly name: string; readonly email: string | null };
/** Gives an identity its pseudonym. The identity map, or a stub in tests. */
export type ActorFor = (who: Identity) => string;

export type Findings = {
  /** The PR's head SHA as the run read it, or null when it couldn't read the PR. */
  readonly head: string | null;
  readonly found: readonly CollectedItem[];
  readonly unreached: readonly Unreached[];
  readonly sources: readonly Source[];
  readonly unrecorded: readonly Unrecorded[];
  /** Governed claim places read from the PR (e.g. `pr-body`), empty when none enabled or PR unreadable. */
  readonly places: readonly PlaceRead[];
};

/** The media type a diff request is sent with. */
export const diffMediaType = 'application/vnd.github.diff';
/**
 * Whether a request is sent with the diff media type: exactly a compare of two full
 * SHAs with no query string. The merge base is read as JSON with `?per_page=1`, so
 * the two never share a request string.
 */
export const isDiffRequest = (request: string): boolean => /^GET \/repos\/[^/\s]+\/[^/\s]+\/compare\/[0-9a-f]{40}\.\.\.[0-9a-f]{40}$/.test(request);

const perPage = 100;
/** The commit endpoint lists at most 300 files on its first page. */
const commitFilesMax = 300;
/** Upper page bound for paginated REST endpoints (30 pages = 3,000 items max). */
const maxListPages = 30;
/** Commit status context published by Fieldstation itself; excluded from collection to prevent self-feedback loops. */
const fieldstationStatusContext = 'Fieldstation';
/** Check-run job names published by Fieldstation's own workflows; excluded from collection to prevent self-feedback loops. */
const fieldstationCheckNames = new Set(['Fieldstation', 'Fieldstation PR Referee & Brief']);
const fullSha = /^[0-9a-f]{40}$/;

const conclusions: { readonly [c: string]: EvidenceItem['outcome'] } = {
  success: 'success',
  failure: 'failure',
  timed_out: 'failure',
  startup_failure: 'failure',
  cancelled: 'other',
  skipped: 'other',
  neutral: 'other',
  stale: 'other',
  action_required: 'other',
};
const reviewStates: { readonly [s: string]: Exclude<ReviewState, 'dismissed'> } = {
  APPROVED: 'approved',
  CHANGES_REQUESTED: 'changes-requested',
  COMMENTED: 'commented',
};
/** A `review_dismissed` event gives the review's submitted state in lower case. */
const submittedStates: { readonly [s: string]: Exclude<ReviewState, 'dismissed'> } = {
  approved: 'approved',
  changes_requested: 'changes-requested',
  commented: 'commented',
};

type Json = Record<string, unknown>;
const shape = (where: string): never => {
  throw new Error(`unexpected GitHub response shape: ${where}`);
};
const obj = (x: unknown, where: string): Json => (typeof x === 'object' && x !== null && !Array.isArray(x) ? (x as Json) : shape(where));
const arr = (x: unknown, where: string): unknown[] => (Array.isArray(x) ? x : shape(where));
const str = (x: unknown, where: string): string => (typeof x === 'string' && x !== '' ? x : shape(where));
const shaStr = (x: unknown, where: string): string => (typeof x === 'string' && fullSha.test(x) ? x : shape(where));
const int = (x: unknown, where: string): number => (Number.isSafeInteger(x) ? (x as number) : shape(where));
const github = (time: unknown, where: string): SourceTime => ({ basis: 'platform-recorded', clock: 'github', time: str(time, where) });

const isOk = (status: number | null) => status !== null && status >= 200 && status <= 299;
export function resultOf(status: number | null): Exclude<SourceResult, 'ok' | 'cut-off'> {
  if (status === 401 || status === 403) return 'forbidden';
  if (status === 404) return 'not-found';
  return 'error';
}

/** Reads what the responses hold, in dependency order, noting the requests still needed. */
function walk(change: ChangeId, responses: Responses) {
  const root = `GET /repos/${change.owner}/${change.repo}`;
  const needed: string[] = [];
  const failed = new Map<string, Unreached>();
  const cutOff = new Set<string>();
  const tooLarge = new Set<string>();

  /** A response's body, or undefined while it's needed or when it failed. */
  const get = (request: string, affects: Affects): unknown => {
    const r = responses.get(request);
    if (r === undefined) return void needed.push(request);
    if (!isOk(r.status)) return void failed.set(request, { request, result: resultOf(r.status), status: r.status, affects });
    return r.body;
  };
  /** Every page of a list up to `maxPages`, or undefined until all are read or when one failed. */
  const list = (base: string, affects: Affects, items: (body: unknown, where: string) => unknown[], maxPages = maxListPages) => {
    const all: unknown[] = [];
    for (let page = 1; ; page++) {
      const request = `${base}${base.includes('?') ? '&' : '?'}per_page=${perPage}&page=${page}`;
      const body = get(request, affects);
      if (body === undefined) return undefined;
      const these = items(body, request);
      all.push(...these);
      if (these.length < perPage || page === maxPages) return { items: all, last: request, truncated: these.length >= perPage && page === maxPages };
    }
  };
  const plain = (body: unknown, where: string) => arr(body, where);
  /** A diff's text, null when it wasn't read in full, or undefined while it's needed or when it failed. */
  const diff = (request: string, files: number | null): string | null | undefined => {
    const r = responses.get(request);
    if (r === undefined) return void needed.push(request);
    // GitHub refuses a diff it won't produce in full with 406.
    if (r.status === 406) {
      tooLarge.add(request);
      return null;
    }
    if (!isOk(r.status)) return void failed.set(request, { request, result: resultOf(r.status), status: r.status, affects: { kind: 'merge' } });
    const text = typeof r.body === 'string' ? r.body : shape(`diff ${request}`);
    // A diff cut off silently would look complete: its files must number what GitHub counts elsewhere.
    if (files !== null && diffFiles(text) === files) return text;
    cutOff.add(request);
    return null;
  };

  const done = (read: Read | null) => ({ needed: [...new Set(needed)], failed: [...failed.values()], cutOff, tooLarge, read });
  const prBody = get(`${root}/pulls/${change.number}`, { kind: 'pr' });
  if (prBody === undefined) return done(null);
  const pr = obj(prBody, 'pull request');

  const head = shaStr(obj(pr.head, 'head').sha, 'head.sha');
  const base = shaStr(obj(pr.base, 'base').sha, 'base.sha');
  const landed = pr.merged === true ? shaStr(pr.merge_commit_sha, 'merge_commit_sha') : null;
  const prBase = `${root}/pulls/${change.number}`;

  const reviewsList = list(`${prBase}/reviews`, { kind: 'reviews' }, plain);
  if (reviewsList?.truncated) {
    cutOff.add(reviewsList.last);
    failed.set(reviewsList.last, { request: reviewsList.last, result: 'too-large', status: responses.get(reviewsList.last)!.status, affects: { kind: 'reviews' } });
  }
  const reviews = reviewsList?.items.map((r, i) => obj(r, `reviews[${i}]`));
  const commits = list(`${prBase}/commits`, { kind: 'participants' }, plain);
  if (commits !== undefined && (commits.truncated || commits.items.length < int(pr.commits, 'commits'))) {
    // The endpoint lists at most 250 commits: trailers in the rest weren't read.
    cutOff.add(commits.last);
    failed.set(commits.last, { request: commits.last, result: 'too-large', status: responses.get(commits.last)!.status, affects: { kind: 'participants' } });
  }
  const files = list(`${prBase}/files`, { kind: 'changed-paths', sha: head }, plain, maxListPages);
  const changedFiles = int(pr.changed_files, 'changed_files');
  if (files !== undefined && (files.items.length !== changedFiles || files.items.length >= maxListPages * perPage)) cutOff.add(files.last);
  // Without the merge base, the landed relation can't be read either, so the merge waits for it.
  const landsElsewhere = landed !== null && landed !== head;
  const compare = get(`${root}/compare/${base}...${head}?per_page=1`, landsElsewhere ? { kind: 'merge' } : { kind: 'changed-paths', sha: head });
  const mergeBase = compare === undefined ? null : shaStr(obj(obj(compare, 'compare').merge_base_commit, 'merge_base_commit').sha, 'merge_base_commit.sha');

  const submitted = (reviews ?? []).filter((r) => r.state !== 'PENDING');
  const timeline = submitted.some((r) => r.state === 'DISMISSED') ? list(`${root}/issues/${change.number}/timeline`, { kind: 'reviews' }, plain) : null;
  if (timeline?.truncated) {
    cutOff.add(timeline.last);
    failed.set(timeline.last, { request: timeline.last, result: 'too-large', status: responses.get(timeline.last)!.status, affects: { kind: 'reviews' } });
  }

  // Evidence is read for the head, each commit a review names, and the landed commit.
  const reviewed = submitted.flatMap((r) => (typeof r.commit_id === 'string' && fullSha.test(r.commit_id) ? [r.commit_id] : []));
  const evidenceShas = [...new Set([head, ...reviewed, ...(landed === null ? [] : [landed])])];
  const checkRuns: { sha: string; run: Json; event: string | null }[] = [];
  const statuses: { sha: string; status: Json }[] = [];
  for (const sha of evidenceShas) {
    const affects: Affects = { kind: 'evidence', sha };
    const runs = list(`${root}/commits/${sha}/check-runs?filter=all`, affects, (b, w) => arr(obj(b, w).check_runs, `${w} check_runs`));
    if (runs?.truncated) {
      cutOff.add(runs.last);
      failed.set(runs.last, { request: runs.last, result: 'too-large', status: responses.get(runs.last)!.status, affects });
    }
    for (const [i, x] of (runs?.items ?? []).entries()) {
      const run = obj(x, `check run ${i} on ${sha}`);
      let event: string | null = null;
      const outcome = settled(run);
      if (outcome !== undefined && outcome !== null && str(obj(run.app, 'check run app').slug, 'app.slug') === 'github-actions') {
        // The trigger is the workflow run's. Without it the run is still recorded, with no trigger.
        const suite = int(obj(run.check_suite, 'check_suite').id, 'check_suite.id');
        const found = get(`${root}/actions/runs?check_suite_id=${suite}`, affects);
        const first = found === undefined ? undefined : arr(obj(found, 'workflow runs').workflow_runs, 'workflow_runs')[0];
        event = first === undefined ? null : str(obj(first, 'workflow run').event, 'workflow run event');
      }
      checkRuns.push({ sha, run, event });
    }
    const posts = list(`${root}/commits/${sha}/statuses`, affects, plain);
    if (posts?.truncated) {
      cutOff.add(posts.last);
      failed.set(posts.last, { request: posts.last, result: 'too-large', status: responses.get(posts.last)!.status, affects });
    }
    for (const [i, x] of (posts?.items ?? []).entries()) statuses.push({ sha, status: obj(x, `status ${i} on ${sha}`) });
  }

  const commitShas = [...new Set([head, ...(mergeBase === null ? [] : [mergeBase]), ...reviewed, ...(landed === null ? [] : [landed])])];
  const commitsRead = new Map<string, Json>();
  for (const sha of commitShas) {
    const c = get(`${root}/commits/${sha}`, { kind: 'commit', sha });
    if (c !== undefined) commitsRead.set(sha, obj(c, `commit ${sha}`));
  }

  let changes: Read['changes'];
  const landedCommit = landsElsewhere ? commitsRead.get(landed) : undefined;
  if (landedCommit !== undefined && mergeBase !== null && arr(landedCommit.parents, 'parents').length > 0) {
    const first = shaStr(obj(arr(landedCommit.parents, 'parents')[0], 'parents[0]').sha, 'parents[0].sha');
    const listed = arr(landedCommit.files, 'files').length;
    const headChange = diff(`${root}/compare/${mergeBase}...${head}`, changedFiles);
    const landedChange = diff(`${root}/compare/${first}...${landed}`, listed < commitFilesMax ? listed : null);
    if (headChange !== undefined && landedChange !== undefined) changes = { head: headChange, landed: landedChange };
  }

  const filesRead = files === undefined ? undefined : { items: files.items, complete: !cutOff.has(files.last) };
  return done({ pr, head, landed, mergeBase, reviews: submitted, timeline: timeline?.items, commits: commits?.items, files: filesRead, checkRuns, statuses, commitsRead, changes });
}

/** What a walk read, once the PR itself was read. A list is undefined while it's needed or when it failed. */
type Read = {
  readonly pr: Json;
  readonly head: string;
  readonly landed: string | null;
  readonly mergeBase: string | null;
  readonly reviews: readonly Json[];
  readonly timeline: readonly unknown[] | undefined;
  readonly commits: readonly unknown[] | undefined;
  readonly files: { readonly items: readonly unknown[]; readonly complete: boolean } | undefined;
  readonly checkRuns: readonly { readonly sha: string; readonly run: Json; readonly event: string | null }[];
  readonly statuses: readonly { readonly sha: string; readonly status: Json }[];
  readonly commitsRead: ReadonlyMap<string, Json>;
  /** The two changes the landed relation compares, each null when it wasn't read in full; undefined until both are read, or when they aren't needed. */
  readonly changes: { readonly head: string | null; readonly landed: string | null } | undefined;
};

/** A completed check run's outcome, `undefined` while it isn't settled, or null for an unmapped conclusion. */
function settled(run: Json): EvidenceItem['outcome'] | null | undefined {
  if (run.status !== 'completed') return undefined;
  return typeof run.conclusion === 'string' && Object.hasOwn(conclusions, run.conclusion) ? conclusions[run.conclusion]! : null;
}

/** The GET requests a run still has to send for this PR, given the responses so far. Empty once the responses are complete. */
export function requestsNeeded(change: ChangeId, responses: Responses): string[] {
  return walk(change, responses).needed;
}

/**
 * Extracts strictly non-PII commit signature verification status from GitHub's
 * `commit.verification` object (`verified` + normalized `reason` slug). Never reads
 * or retains `signature`, `payload`, emails, or names. Defaults to `unknown` when absent
 * or if a reason string fails slug/secret checks.
 */
function extractCommitVerification(commitDetail: Json): CommitVerification {
  const raw = commitDetail.verification;
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return UNKNOWN_COMMIT_VERIFICATION;
  }
  const v = raw as Json;
  if (typeof v.verified !== 'boolean') {
    return UNKNOWN_COMMIT_VERIFICATION;
  }
  const normalizedReason =
    typeof v.reason === 'string' ? v.reason.trim().toLowerCase() : '';
  const reason =
    COMMIT_VERIFICATION_REASON_RE.test(normalizedReason) && !containsSecret(normalizedReason)
      ? normalizedReason
      : 'unknown';
  return { verified: v.verified, reason };
}

/** The actor item for a GitHub account: what the platform says it is, and for a bot, its app. */
export function accountItem(id: string, type: string, login: string): ActorItem {
  const kind = type === 'User' ? 'user' : type === 'Bot' ? 'bot' : 'unknown';
  // A bot's app is its login, verbatim: the user object has no app slug.
  return { type: 'actor', id, account: kind, app: kind === 'bot' ? login : null };
}

/**
 * The run's findings from a complete set of responses.
 * When `claimPlaces` includes `'pr-body'` and the PR was read, returns the PR
 * body as a `PlaceRead` for `@fieldstationsh/core` to parse without storing raw
 * text in the ledger. Throws if a request is still needed or a response has an
 * unexpected shape.
 */
export function mapResponses(change: ChangeId, responses: Responses, actorFor: ActorFor, claimPlaces: readonly ClaimsPlace[] = []): Findings {
  const { needed, failed, cutOff, tooLarge, read: w } = walk(change, responses);
  if (needed.length > 0) throw new Error(`the responses are incomplete: ${needed.join(', ')} still needed`);
  const result = (request: string, status: number | null): SourceResult => (tooLarge.has(request) ? 'too-large' : isOk(status) ? (cutOff.has(request) ? 'cut-off' : 'ok') : resultOf(status));
  const sources: Source[] = [...responses].map(([request, r]) => ({ request, result: result(request, r.status), status: r.status, actor: null }));
  if (w === null) return { head: null, found: [], unreached: failed, sources, unrecorded: [], places: [] };

  const actors = new Map<string, CollectedItem>();
  const account = (user: unknown, where: string): string => {
    const u = obj(user, where);
    const type = str(u.type, `${where}.type`);
    const login = str(u.login, `${where}.login`);
    const id = actorFor({ kind: 'account', id: int(u.id, `${where}.id`), login, type });
    if (!actors.has(id)) actors.set(id, accountItem(id, type, login));
    return id;
  };
  const unrecorded: Unrecorded[] = [];
  const items: CollectedItem[] = [];
  const pr = w.pr;

  const places: PlaceRead[] = [];
  if (claimPlaces.includes('pr-body')) {
    const rawBody = pr.body;
    const text = rawBody === null || rawBody === undefined ? '' : typeof rawBody === 'string' ? rawBody : shape('pr.body');
    places.push({ place: 'pr-body', text });
  }

  items.push({ type: 'participant', id: 'pa-author', role: 'author', actor: account(pr.user, 'pr.user'), source: 'platform', detail: 'PR author', at: github(pr.created_at, 'pr.created_at') });
  for (const [i, x] of (w.commits ?? []).entries()) {
    const c = obj(x, `commits[${i}]`);
    const sha = str(c.sha, `commits[${i}].sha`);
    const detail = obj(c.commit, `commits[${i}].commit`);
    trailers(str(detail.message, `commits[${i}].message`)).forEach((who, k) => {
      // The trailer is a claim, never a prompter, and its name and email stay in the identity map.
      const id = actorFor({ kind: 'trailer', ...who });
      if (!actors.has(id)) actors.set(id, { type: 'actor', id, account: 'unknown', app: null });
      const at: SourceTime = { basis: 'producer-reported', time: str(obj(detail.committer, 'committer').date, 'committer.date') };
      items.push({ type: 'participant', id: `pa-trailer-${sha}-${k + 1}`, role: 'co-author', actor: id, source: 'commit-trailer', detail: `Co-Authored-By trailer in commit ${sha}`, at });
    });
  }

  for (const [sha, c] of w.commitsRead) {
    const commitDetail = obj(c.commit, 'commit');
    const committed = str(obj(commitDetail.committer, 'committer').date, 'committer.date');
    const parents = arr(c.parents, 'parents').map((p, i) => str(obj(p, `parents[${i}]`).sha, `parents[${i}].sha`));
    const verification = extractCommitVerification(commitDetail);
    items.push({
      type: 'commit',
      sha,
      tree: str(obj(commitDetail.tree, 'tree').sha, 'tree.sha'),
      parents,
      at: { basis: 'producer-reported', time: committed },
      verification,
    });
  }
  const recorded = (sha: string) => w.commitsRead.has(sha);

  if (w.files !== undefined && w.mergeBase !== null && recorded(w.head)) {
    const paths = w.files.items.map((f, i) => {
      const file = obj(f, `files[${i}]`);
      return { path: str(file.filename, `files[${i}].filename`), previous: typeof file.previous_filename === 'string' ? file.previous_filename : null };
    });
    items.push({ type: 'changed-paths', id: `cp-${w.head}-${w.mergeBase}`, revision: w.head, mergeBase: w.mergeBase, source: 'platform-api', complete: w.files.complete, paths, at: { basis: 'unknown' } });
  }

  const dismissals: CollectedItem[] = [];
  const byTime = (a: { at: SourceTime; id: string }, b: { at: SourceTime; id: string }) => timeOf(a.at).localeCompare(timeOf(b.at)) || a.id.localeCompare(b.id);
  const reviews: (CollectedItem & { type: 'review' })[] = [];
  for (const r of w.reviews) {
    const id = String(int(r.id, 'review.id'));
    if (typeof r.commit_id !== 'string' || !fullSha.test(r.commit_id)) {
      unrecorded.push({ source: 'review', id, why: 'no-commit', detail: null });
      continue;
    }
    if (!recorded(r.commit_id)) continue; // Its commit's gap covers it.
    let state = reviewStates[String(r.state)];
    let dismissal: Json | undefined;
    if (r.state === 'DISMISSED') {
      dismissal = (w.timeline ?? []).map((e, i) => obj(e, `timeline[${i}]`)).find((e) => e.event === 'review_dismissed' && obj(e.dismissed_review, 'dismissed_review').review_id === r.id);
      state = dismissal === undefined ? undefined : submittedStates[String(obj(dismissal.dismissed_review, 'dismissed_review').state)];
      if (state === undefined) {
        unrecorded.push({ source: 'review', id, why: 'no-original-state', detail: null });
        continue;
      }
    } else if (state === undefined) shape(`review ${id} state ${String(r.state)}`);
    const reviewer = r.user === null ? null : account(r.user, `review ${id} user`);
    reviews.push({ type: 'review', id: `rv-${id}`, reviewer, state: state!, commit: r.commit_id, dismisses: null, dismissedBy: null, at: github(r.submitted_at, `review ${id} submitted_at`) });
    if (dismissal === undefined) continue;
    // Only an approval can be dismissed in the ledger; another dismissal is logged.
    if (state !== 'approved') unrecorded.push({ source: 'review', id, why: 'dismissed-not-approval', detail: String(obj(dismissal.dismissed_review, 'dismissed_review').state) });
    else dismissals.push({ type: 'review', id: `rv-${id}-dismissed`, reviewer, state: 'dismissed', commit: null, dismisses: `rv-${id}`, dismissedBy: account(dismissal.actor, `dismissal of ${id}`), at: github(dismissal.created_at, `dismissal of ${id}`) });
  }
  items.push(...reviews.sort(byTime), ...(dismissals as typeof reviews).sort(byTime));

  const evidence: EvidenceItem[] = [];
  const seenRuns = new Set<number>();
  for (const { run, event } of w.checkRuns) {
    const runId = int(run.id, 'check run id');
    if (seenRuns.has(runId)) continue;
    seenRuns.add(runId);
    const name = str(run.name, 'check run name');
    // Never ingest Fieldstation's own workflow check runs as input evidence: prevents self-poisoning feedback loops.
    if (fieldstationCheckNames.has(name)) continue;
    const outcome = settled(run);
    if (outcome === undefined) unrecorded.push({ source: 'check-run', id: String(runId), why: 'unsettled', detail: String(run.status) });
    else if (outcome === null) unrecorded.push({ source: 'check-run', id: String(runId), why: 'unknown-conclusion', detail: String(run.conclusion) });
    if (outcome === undefined || outcome === null) continue;
    const app = str(obj(run.app, 'app').slug, 'app.slug');
    const sha = str(run.head_sha, 'head_sha');
    const suite = String(int(obj(run.check_suite, 'check_suite').id, 'check_suite.id'));
    const actions = app === 'github-actions';
    const locator = str(run.html_url, 'html_url');
    const hashed = { id: runId, name, app, head_sha: sha, status: run.status, conclusion: run.conclusion, completed_at: run.completed_at, check_suite: suite, html_url: locator, ...(actions ? { event } : {}) };
    evidence.push({
      type: 'evidence',
      id: `cr-${runId}`,
      kind: 'check-run',
      name,
      outcome,
      asserts: `Check run "${name}" by ${app} concluded ${String(run.conclusion)}`,
      run: actions ? { source: 'actions', event, sha, suite } : { source: 'app-check-run', sha, suite },
      producer: { identifiedBy: 'platform', name: app, runner: actions ? 'repo-workflow' : 'unknown' },
      poster: null,
      locator,
      contentHash: sha256Hex(canonicalize(hashed)),
      at: github(run.completed_at, `check run ${runId} completed_at`),
    });
  }
  for (const { sha, status } of w.statuses) {
    const id = int(status.id, 'status id');
    const state = String(status.state) as StatusState;
    if (!statusStates.includes(state)) shape(`status ${id} state ${state}`);
    const context = str(status.context, `status ${id} context`);
    // Never ingest Fieldstation's own published commit status as input evidence: doing so would create a self-poisoning feedback loop.
    if (context === fieldstationStatusContext) continue;
    const poster = status.creator === null ? null : account(status.creator, `status ${id} creator`);
    const rawTarget = typeof status.target_url === 'string' && status.target_url !== '' ? sanitizeLocatorUrl(status.target_url) : null;
    const locator = rawTarget ?? sanitizeLocatorUrl(str(status.url, `status ${id} url`)) ?? str(status.url, `status ${id} url`);
    // The poster is left out of the hash and the assertion: its pseudonym changes when the identity map does.
    const hashed = { id, sha, state, context, target_url: rawTarget, created_at: status.created_at };
    evidence.push({
      type: 'evidence',
      id: `st-${id}`,
      kind: 'commit-status',
      name: context,
      outcome: statusOutcome[state],
      asserts: `Posted ${state} for context "${context}"`,
      run: { source: 'status', context, state, sha },
      producer: { identifiedBy: 'uploader', name: context, runner: 'unknown' },
      poster,
      locator,
      contentHash: sha256Hex(canonicalize(hashed)),
      at: github(status.created_at, `status ${id} created_at`),
    });
  }
  items.push(...evidence.sort(byTime));

  const landedAs = w.landed === null || !recorded(w.head) ? null : landing(w, int(pr.commits, 'commits'));
  if (landedAs !== null) items.push({ type: 'merge', id: `mg-${change.number}`, by: account(pr.merged_by, 'merged_by'), headAtMerge: w.head, landed: w.landed!, ...landedAs, at: github(pr.merged_at, 'merged_at') });

  return { head: w.head, found: [...actors.values(), ...items], unreached: failed, sources, unrecorded, places };
}

/**
 * How the PR landed: the method, and the landed commit's relation to the merged
 * head. Null until what they're built from has been read: the landed commit and both
 * changes. A gap covers each of them.
 */
function landing(w: Read, commits: number): { method: MergeMethod; relation: LandedRelation } | null {
  if (w.landed === w.head) return { method: 'fast-forward', relation: 'same-commit' };
  const landed = w.commitsRead.get(w.landed!);
  if (landed === undefined) return null;
  const parents = arr(landed.parents, 'parents').map((p, i) => str(obj(p, `parents[${i}]`).sha, `parents[${i}].sha`));
  // REST doesn't report the method, and a squash looks like a one-commit rebase.
  const method = parents.length === 2 && parents[1] === w.head ? 'merge' : 'unknown';
  if (parents.length === 0) return { method, relation: 'unknown' };
  if (w.changes === undefined) return null;
  const head = w.changes.head === null ? null : patchId(w.changes.head);
  const after = w.changes.landed === null ? null : patchId(w.changes.landed);
  if (head === null || after === null) return { method, relation: 'unknown' };
  if (head === after) return { method, relation: 'patch-equivalent-established' };
  // A first-parent diff covers only a rebase's last commit, so a difference establishes something
  // only for a merge commit or a one-commit PR.
  return { method, relation: method === 'merge' || (parents.length === 1 && commits === 1) ? 'differs-established' : 'unknown' };
}

const timeOf = (at: SourceTime) => (at.basis === 'unknown' ? '' : at.time);

/** Strips userinfo, query parameters, and fragments from a URL before recording in the immutable ledger (Hard Invariant #5). */
function sanitizeLocatorUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    u.username = '';
    u.password = '';
    u.search = '';
    u.hash = '';
    return u.toString();
  } catch {
    return null;
  }
}

/** The `Co-Authored-By` trailers in a commit message's last paragraph, as git reads trailers. Linear-time and CRLF-safe. */
export function trailers(message: string): { name: string; email: string | null }[] {
  const normalized = message.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trimEnd();
  const last = normalized.split(/\n[ \t]*\n/).at(-1) ?? '';
  const out: { name: string; email: string | null }[] = [];
  for (const line of last.split('\n')) {
    if (!/^co-authored-by:/i.test(line)) continue;
    const value = line.slice('co-authored-by:'.length).trim();
    if (value === '') continue;
    const lt = value.lastIndexOf('<');
    if (lt >= 0 && value.endsWith('>') && !value.slice(lt + 1, -1).includes('<')) {
      const name = value.slice(0, lt).trim();
      const rawEmail = value.slice(lt + 1, -1).trim();
      if (name !== '') out.push({ name, email: rawEmail === '' ? null : rawEmail.toLowerCase() });
    } else {
      out.push({ name: value, email: null });
    }
  }
  return out;
}
