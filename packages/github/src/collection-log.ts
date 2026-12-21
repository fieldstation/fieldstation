// The tenant's collection log: one entry per collection run, per operator action,
// and per deletion and erasure, append-only and hash-chained like a ledger.
//
// The log holds no personal data: no erasure can reach an append-only chain, so a
// request may name only the change's repository, the placeholder `GET /users/{login}`,
// or an action's `GET /user`, never a login, and an action lists the IDs of what it
// recorded, never its free text.

import { appendFileSync, existsSync, readFileSync } from 'node:fs';

import { canonicalize, runByValues, utcSeconds, type ChangeId, type LedgerEntry, type RunBy } from '@fieldstationsh/core';

import { sha256Hex } from './hash.ts';
import type { ActorDiffers } from './new-steps.ts';

export const logFormatVersion = 1;
export const logEntryKinds = ['run', 'action', 'deletion', 'erasure'] as const;

/** What a request returned. `cut-off`: read, but the list may be shorter than the source's own count. */
export const sourceResults = ['ok', 'cut-off', 'forbidden', 'not-found', 'too-large', 'error'] as const;
export type SourceResult = (typeof sourceResults)[number];

/** The only request that names an account, with the login left out. */
export const userLookup = 'GET /users/{login}';
/** The account behind the token, which an operator action reads. It names no one. */
export const tokenUser = 'GET /user';

/** The operator commands, each logged as an action. */
export const operatorCommands = ['link', 'judge', 'retract', 'accept-risk', 'split', 'authorize'] as const;
export type OperatorCommand = (typeof operatorCommands)[number];

/** Why a whole ledger was deleted: a fixed set, since the log can't erase free text. */
export const deletionReasons = ['retention', 'erasure-request', 'collected-in-error'] as const;
export type DeletionReason = (typeof deletionReasons)[number];

export type Source = {
  /** The GET request as sent, except that a user lookup is always `userLookup`. */
  readonly request: string;
  readonly result: SourceResult;
  /** The HTTP status, or null when no response came. */
  readonly status: number | null;
  /** For a user lookup, or an action's `GET /user`, that resolved: the account's pseudonym; otherwise null. */
  readonly actor: string | null;
};

/** `item`: an item the ledger already records, by its ledger ID. The others name the platform's ID. */
export const unrecordedSources = ['check-run', 'review', 'item'] as const;
export const unrecordedReasons = ['unsettled', 'unknown-conclusion', 'no-original-state', 'no-commit', 'dismissed-not-approval', 'actor-differs'] as const;
/** The reasons with no platform value behind them. */
const valueless: readonly unknown[] = ['no-original-state', 'no-commit'];

export type Unrecorded = {
  readonly source: (typeof unrecordedSources)[number];
  /** The platform's ID for the item. */
  readonly id: string;
  readonly why: (typeof unrecordedReasons)[number];
  /**
   * The platform's value behind `why`, verbatim: the check run's status or conclusion, or the dismissed review's state.
   * For `actor-differs`, the fields that differ, comma-separated, never the actors. Null for `no-original-state` and `no-commit`.
   */
  readonly detail: string | null;
};

export const ledgerOutcomes = ['created', 'appended', 'nothing-new', 'refused'] as const;

export type LedgerOutcome = {
  readonly outcome: (typeof ledgerOutcomes)[number];
  /** How many entries the run wrote to the ledger. */
  readonly entries: number;
  /** Why the ledger refused the run, for `refused`; otherwise null. */
  readonly reason: string | null;
  /** The ledger's last entry after the run, or null when it has no readable last entry. */
  readonly head: { readonly seq: number; readonly hash: string } | null;
};

/** One run, as its caller describes it. */
export type RunRecord = {
  readonly run: { readonly id: string; readonly start: string; readonly end: string };
  readonly change: ChangeId;
  readonly sources: readonly Source[];
  readonly unrecorded: readonly Unrecorded[];
  readonly ledger: LedgerOutcome;
};

export type ActionHeader<C extends string> = { readonly id: string; readonly at: string; readonly command: C; readonly runBy?: RunBy };
/** A record as a writer gives it: with the declaration. */
export type Declared<R extends { readonly action: object }> = R & { readonly action: { readonly runBy: RunBy } };

export type ActionRecord = {
  readonly action: ActionHeader<OperatorCommand>;
  readonly change: ChangeId;
  readonly sources: readonly Source[];
  readonly items: readonly string[];
  readonly ledger: LedgerOutcome;
};

export type DeletionRecord = {
  readonly action: ActionHeader<'delete'>;
  readonly change: ChangeId;
  readonly reason: DeletionReason;
  readonly sources: readonly Source[];
  readonly ledger: { readonly head: { readonly seq: number; readonly hash: string } | null };
  readonly removed: number;
  readonly outcome: 'deleted' | 'refused';
  readonly refusal: string | null;
};

export type ErasureRecord = {
  readonly action: ActionHeader<'erase'>;
  readonly sources: readonly Source[];
  readonly removed: number;
  readonly outcome: 'erased' | 'refused';
  readonly refusal: string | null;
};

type Envelope = {
  readonly v: 1;
  readonly seq: number;
  readonly prev: string | null;
  readonly hash: string;
  readonly tenant: string;
  readonly mode: 'shadow';
  readonly recordedBy: string;
};
export type RunEntry = Envelope & { readonly kind: 'run' } & RunRecord;
export type ActionEntry = Envelope & { readonly kind: 'action' } & ActionRecord;
export type DeletionEntry = Envelope & { readonly kind: 'deletion' } & DeletionRecord;
export type ErasureEntry = Envelope & { readonly kind: 'erasure' } & ErasureRecord;
export type LogEntry = RunEntry | ActionEntry | DeletionEntry | ErasureEntry;

/** A log entry's run or action ID. */
export const logEntryId = (e: LogEntry): string => (e.kind === 'run' ? e.run.id : e.action.id);

export const logErrorKinds = [
  'partial-line',
  'invalid-json',
  'not-canonical',
  'missing-field',
  'unexpected-field',
  'unsupported-version',
  'unknown-kind',
  'invalid-value',
  'hash-mismatch',
  'broken-chain',
  'inconsistent',
] as const;
export type LogError = { readonly line: number; readonly seq: number | null; readonly kind: (typeof logErrorKinds)[number]; readonly message: string };
export type LogReadResult = { readonly entries: readonly LogEntry[]; readonly errors: readonly LogError[] };

const envelope = ['v', 'seq', 'prev', 'hash', 'tenant', 'mode', 'kind', 'recordedBy'] as const;
const kindFields: { readonly [K in LogEntry['kind']]: readonly string[] } = {
  run: ['run', 'change', 'sources', 'unrecorded', 'ledger'],
  action: ['action', 'change', 'sources', 'items', 'ledger'],
  deletion: ['action', 'change', 'reason', 'sources', 'ledger', 'removed', 'outcome', 'refusal'],
  erasure: ['action', 'sources', 'removed', 'outcome', 'refusal'],
};

const isIn = <T extends string>(set: readonly T[], x: unknown): x is T => (set as readonly unknown[]).includes(x);
const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
const nonEmpty = (x: unknown): x is string => typeof x === 'string' && x !== '';
const count = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0;
const hasExactly = (o: Record<string, unknown>, keys: readonly string[]) => Object.keys(o).length === keys.length && keys.every((k) => k in o);

/** What's wrong with a run's own content, as values. Shared by the writer and the reader. */
export function runProblems(o: Record<string, unknown>): string[] {
  const out: string[] = [];
  const run = o.run;
  if (!isObject(run) || !hasExactly(run, ['id', 'start', 'end'])) out.push('run is not { id, start, end }');
  else {
    if (typeof run.id !== 'string' || !/^run-[0-9a-f]{12}$/.test(run.id)) out.push(`run.id ${JSON.stringify(run.id)} is not run- and 12 hex digits`);
    const start = typeof run.start === 'string' ? utcSeconds(run.start) : null;
    const end = typeof run.end === 'string' ? utcSeconds(run.end) : null;
    if (start === null || end === null) out.push('run.start and run.end must be UTC times');
    else if (end < start) out.push('run.end is before run.start');
  }
  const repoPrefix = changeProblems(o.change, out);
  sourcesProblems(o.sources, repoPrefix, false, out);

  if (!Array.isArray(o.unrecorded)) out.push('unrecorded is not a list');
  else
    o.unrecorded.forEach((u: unknown, i) => {
      const at = `unrecorded[${i}]`;
      if (!isObject(u) || !hasExactly(u, ['source', 'id', 'why', 'detail'])) return void out.push(`${at} is not { source, id, why, detail }`);
      if (!isIn(unrecordedSources, u.source)) out.push(`${at}.source ${JSON.stringify(u.source)} is not one of ${unrecordedSources.join(', ')}`);
      if (!nonEmpty(u.id)) out.push(`${at}.id is not a non-empty string`);
      if (!isIn(unrecordedReasons, u.why)) out.push(`${at}.why ${JSON.stringify(u.why)} is not one of ${unrecordedReasons.join(', ')}`);
      if (valueless.includes(u.why) ? u.detail !== null : !nonEmpty(u.detail)) out.push(`${at}.detail is the platform's value for unsettled, unknown-conclusion, and dismissed-not-approval, else null`);
      if ((u.source === 'item') !== (u.why === 'actor-differs')) out.push(`${at}: source item exactly when why is actor-differs`);
      // Field names only: an actor here would link an erased pseudonym to its new one.
      if (u.why === 'actor-differs' && !(typeof u.detail === 'string' && /^[A-Za-z]+(?:, [A-Za-z]+)*$/.test(u.detail))) out.push(`${at}.detail names the fields that differ, never the actors`);
    });

  ledgerProblems(o.ledger, ledgerOutcomes, out);
  return out;
}

export function actionProblems(o: Record<string, unknown>): string[] {
  const out: string[] = [];
  const hex = actionHeaderProblems(o.action, operatorCommands, out);
  const repoPrefix = changeProblems(o.change, out);
  sourcesProblems(o.sources, repoPrefix, true, out);

  const items: unknown = o.items;
  if (!Array.isArray(items)) out.push('items is not a list');
  else {
    const ofAction = hex === null ? null : new RegExp(`^(?:(?:lk|su|co|ra|au)-${hex}|pt-${hex}-[1-9]\\d*)$`);
    items.forEach((x: unknown, i) => {
      if (typeof x !== 'string' || !(/^act-[0-9a-f]{12}$/.test(x) || ofAction?.test(x) === true)) out.push(`items[${i}] ${JSON.stringify(x)} is neither an item ID made from the action's ID nor an actor's pseudonym`);
      else if (items.indexOf(x) !== i) out.push(`items[${i}] ${x} is listed twice`);
    });
    if (items.filter((x) => typeof x === 'string' && x.startsWith('act-')).length > 1) out.push("items names more than one actor: an action records only its operator's");
  }

  const l = o.ledger;
  ledgerProblems(l, ['appended', 'refused'], out);
  if (isObject(l) && Array.isArray(items)) {
    if (l.outcome === 'refused' && items.length > 0) out.push('a refused action recorded no items');
    if (l.outcome === 'appended' && (items.length === 0 || !(count(l.entries) && l.entries >= items.length))) out.push('an appended action recorded at least one item, and wrote an entry for each');
  }
  return out;
}

export function removalProblems(o: Record<string, unknown>): string[] {
  const out: string[] = [];
  const deletion = o.kind === 'deletion';
  actionHeaderProblems(o.action, [deletion ? 'delete' : 'erase'], out);
  const done = deletion ? 'deleted' : 'erased';
  if (deletion) {
    changeProblems(o.change, out);
    if (!isIn(deletionReasons, o.reason)) out.push(`reason ${JSON.stringify(o.reason)} is not one of ${deletionReasons.join(', ')}`);
    const l = o.ledger;
    if (!isObject(l) || !hasExactly(l, ['head']) || !headShape(l.head)) out.push('ledger is not { head }, with head { seq, hash } or null');
  }
  const sources: unknown = o.sources;
  if (!Array.isArray(sources) || sources.length > 1) out.push(`sources is not a list of at most one ${tokenUser}`);
  else
    sources.forEach((s: unknown, i) => {
      const at = `sources[${i}]`;
      if (!isObject(s) || !hasExactly(s, ['request', 'result', 'status', 'actor'])) return void out.push(`${at} is not { request, result, status, actor }`);
      if (s.request !== tokenUser) out.push(`${at}.request must be exactly ${tokenUser}`);
      if (!isIn(sourceResults, s.result)) out.push(`${at}.result ${JSON.stringify(s.result)} is not one of ${sourceResults.join(', ')}`);
      if (s.status !== null && !(Number.isSafeInteger(s.status) && (s.status as number) >= 100 && (s.status as number) <= 599)) out.push(`${at}.status is neither an HTTP status nor null`);
      if (s.result === 'ok' ? !(nonEmpty(s.actor) && typeof s.status === 'number' && s.status >= 200 && s.status <= 299) : s.actor !== null) out.push(`${at}.actor is the pseudonym exactly when ${tokenUser} read ok, with a 2xx status, else null`);
    });
  if (!count(o.removed)) out.push('removed is not a count');
  if (o.outcome !== done && o.outcome !== 'refused') out.push(`outcome ${JSON.stringify(o.outcome)} is not ${done} or refused`);
  if (o.outcome === 'refused' ? !nonEmpty(o.refusal) : o.refusal !== null) out.push('refusal says why for refused, and is null otherwise');
  if (o.outcome === 'refused' && o.removed !== 0) out.push('a refused entry removed nothing');
  if (o.outcome === done) {
    if (!(Array.isArray(sources) && sources.length === 1 && isObject(sources[0]) && sources[0].result === 'ok')) out.push(`an entry that ${done} read ${tokenUser}: it's attributed to the token's account`);
    if (!deletion && count(o.removed) && o.removed === 0) out.push('an erasure removed at least one entry: one that matches none is refused');
  }
  return out;
}

function actionHeaderProblems(action: unknown, commands: readonly string[], out: string[]): string | null {
  if (!isObject(action) || !(hasExactly(action, ['id', 'at', 'command', 'runBy']) || hasExactly(action, ['id', 'at', 'command']))) {
    out.push('action is not { id, at, command, runBy }');
    return null;
  }
  if ('runBy' in action && !isIn(runByValues, action.runBy)) out.push(`action.runBy ${JSON.stringify(action.runBy)} is not one of ${runByValues.join(', ')}`);
  const m = typeof action.id === 'string' ? /^op-([0-9a-f]{12})$/.exec(action.id) : null;
  if (m === null) out.push(`action.id ${JSON.stringify(action.id)} is not op- and 12 hex digits`);
  if (typeof action.at !== 'string' || utcSeconds(action.at) === null) out.push('action.at must be a UTC time');
  if (!isIn(commands, action.command)) out.push(`action.command ${JSON.stringify(action.command)} is not one of ${commands.join(', ')}`);
  return m === null ? null : m[1]!;
}

const headShape = (head: unknown): boolean => head === null || (isObject(head) && hasExactly(head, ['seq', 'hash']) && count(head.seq) && typeof head.hash === 'string' && /^[0-9a-f]{64}$/.test(head.hash));

function changeProblems(change: unknown, out: string[]): string | null {
  const ok = isObject(change) && hasExactly(change, ['host', 'owner', 'repo', 'number']) && nonEmpty(change.host) && nonEmpty(change.owner) && nonEmpty(change.repo) && Number.isSafeInteger(change.number) && (change.number as number) > 0;
  if (!ok) out.push('change is not { host, owner, repo, number }');
  return ok ? `GET /repos/${change.owner as string}/${change.repo as string}/` : null;
}

function sourcesProblems(sources: unknown, repoPrefix: string | null, action: boolean, out: string[]): void {
  if (!Array.isArray(sources)) return void out.push('sources is not a list');
  const allowed = `a GET under ${repoPrefix ?? "the change's repository"}, or exactly ${userLookup}${action ? ` or ${tokenUser}` : ''}`;
  sources.forEach((s: unknown, i) => {
    const at = `sources[${i}]`;
    if (!isObject(s) || !hasExactly(s, ['request', 'result', 'status', 'actor'])) return void out.push(`${at} is not { request, result, status, actor }`);
    const names = s.request === userLookup || (action && s.request === tokenUser);
    if (typeof s.request !== 'string' || !(names || (repoPrefix !== null && s.request.startsWith(repoPrefix)))) out.push(`${at}.request must be ${allowed}`);
    if (!isIn(sourceResults, s.result)) out.push(`${at}.result ${JSON.stringify(s.result)} is not one of ${sourceResults.join(', ')}`);
    if (s.status !== null && !(Number.isSafeInteger(s.status) && (s.status as number) >= 100 && (s.status as number) <= 599)) out.push(`${at}.status is neither an HTTP status nor null`);
    const read = s.result === 'ok' || s.result === 'cut-off';
    if (read && !(typeof s.status === 'number' && s.status >= 200 && s.status <= 299)) out.push(`${at}: a source read as ${String(s.result)} needs a 2xx status`);
    if (names && s.result === 'ok' ? !nonEmpty(s.actor) : s.actor !== null) out.push(`${at}.actor is the pseudonym exactly when a user lookup${action ? ' or GET /user' : ''} read ok, else null`);
  });
}

function ledgerProblems(l: unknown, outcomes: readonly string[], out: string[]): void {
  if (!isObject(l) || !hasExactly(l, ['outcome', 'entries', 'reason', 'head'])) return void out.push('ledger is not { outcome, entries, reason, head }');
  const head = l.head;
  const okHead = headShape(head);
  if (!okHead) out.push('ledger.head is neither { seq, hash } nor null');
  if (!isIn(outcomes, l.outcome)) out.push(`ledger.outcome ${JSON.stringify(l.outcome)} is not one of ${outcomes.join(', ')}`);
  if (!count(l.entries)) out.push('ledger.entries is not a count');
  const wrote = l.outcome === 'created' || l.outcome === 'appended';
  if (isIn(outcomes, l.outcome) && count(l.entries) && (wrote ? l.entries === 0 : l.entries !== 0)) out.push(`ledger.entries is ${String(l.entries)}, but the outcome is ${l.outcome}`);
  if (l.outcome === 'refused' ? !nonEmpty(l.reason) : l.reason !== null) out.push('ledger.reason says why for refused, and is null otherwise');
  if (l.outcome !== 'refused' && head === null) out.push(`a ${String(l.outcome)} entry leaves a ledger, so ledger.head can't be null`);
  if (l.outcome === 'created' && okHead && head !== null && count(l.entries) && (head as { seq: number }).seq !== l.entries - 1) out.push("a created ledger's head is its last entry: seq entries - 1");
}

/** Reads collection-log text. Entries with any error are left out of `entries` and reported in `errors`. */
export function readCollectionLog(text: string): LogReadResult {
  const errors: LogError[] = [];
  const entries: LogEntry[] = [];
  const lines = text === '' ? [] : text.split('\n');
  const terminated = text.endsWith('\n');
  if (terminated) lines.pop();
  let previous: { seq: number; hash: string } | 'unreadable' | null = null;
  let tenant: string | null = null;

  for (let i = 0; i < lines.length; i++) {
    const problems: Omit<LogError, 'line' | 'seq'>[] = [];
    const fail = (kind: LogError['kind'], message: string) => problems.push({ kind, message });
    const report = (seq: number | null) => problems.forEach((p) => errors.push({ line: i + 1, seq, ...p }));

    if (!terminated && i === lines.length - 1) {
      fail('partial-line', 'the last line has no line ending, so it may be partly written');
      report(null);
      break;
    }
    let o: unknown;
    try {
      o = JSON.parse(lines[i]!);
    } catch {
      fail('invalid-json', 'not valid JSON');
    }
    if (!isObject(o)) {
      if (problems.length === 0) fail('missing-field', 'not a JSON object');
      report(null);
      previous = 'unreadable';
      continue;
    }
    const seq = count(o.seq) ? o.seq : null;
    if (typeof o.v === 'number' && Number.isInteger(o.v) && o.v > logFormatVersion) {
      fail('unsupported-version', `format version ${o.v} is newer than this reader (${logFormatVersion}); the log is unreadable from this entry on`);
      report(seq);
      break;
    }
    if (o.v !== logFormatVersion) fail('unsupported-version', `format version ${JSON.stringify(o.v) ?? 'missing'} is not supported`);
    const fields = [...envelope, ...(isIn(logEntryKinds, o.kind) ? kindFields[o.kind] : [])];
    for (const k of fields) if (!(k in o)) fail('missing-field', `the entry has no ${k}`);
    if (isIn(logEntryKinds, o.kind)) for (const k of Object.keys(o)) if (!fields.includes(k)) fail('unexpected-field', `a ${o.kind} entry has no field ${k}`);
    if (o.prev !== null && typeof o.prev !== 'string') fail('missing-field', 'prev is neither a hash nor null');
    if (typeof o.hash !== 'string' || !/^[0-9a-f]{64}$/.test(o.hash)) fail('missing-field', 'hash is not 64 lowercase hex digits');
    if (!nonEmpty(o.tenant)) fail('missing-field', 'tenant is not a non-empty string');
    if (o.mode !== 'shadow') fail('missing-field', `mode ${JSON.stringify(o.mode)} is not shadow`);
    if (!nonEmpty(o.recordedBy)) fail('missing-field', 'recordedBy is not a non-empty string');
    if (!isIn(logEntryKinds, o.kind)) fail('unknown-kind', `kind ${JSON.stringify(o.kind)} is not one this reader knows`);
    else for (const p of o.kind === 'run' ? runProblems(o) : o.kind === 'action' ? actionProblems(o) : removalProblems(o)) fail('invalid-value', p);

    let canonical: string | null = null;
    try {
      canonical = canonicalize(o);
    } catch (e) {
      fail('invalid-json', `can't be canonicalized: ${(e as Error).message}`);
    }
    if (canonical !== null) {
      if (canonical !== lines[i]) fail('not-canonical', "the line isn't the entry's JCS form");
      const { hash: _, ...unhashed } = o;
      if (typeof o.hash === 'string' && sha256Hex(canonicalize(unhashed)) !== o.hash) fail('hash-mismatch', 'the hash is not SHA-256 of the entry without its hash; the entry was changed after it was written');
    }
    if (previous === 'unreadable') fail('broken-chain', "the previous line is unreadable, so this entry's place in the chain can't be checked");
    else {
      const wantSeq: number = previous === null ? 0 : previous.seq + 1;
      const wantPrev: string | null = previous === null ? null : previous.hash;
      if (seq !== wantSeq || o.prev !== wantPrev) fail('broken-chain', `expected seq ${wantSeq} after ${wantPrev ?? 'the start'}, found seq ${String(o.seq)} after ${String(o.prev)}; an entry was removed, inserted, reordered, or copied from another log`);
    }
    if (tenant === null && typeof o.tenant === 'string') tenant = o.tenant;
    else if (o.tenant !== tenant) fail('inconsistent', `tenant ${String(o.tenant)} differs from ${String(tenant)}`);

    previous = typeof o.hash === 'string' && seq !== null ? { seq, hash: o.hash } : 'unreadable';
    if (problems.length === 0) entries.push(o as LogEntry);
    else report(seq);
  }
  return { entries, errors };
}

export function readCollectionLogFile(path: string): LogReadResult {
  return readCollectionLog(readFileSync(path, 'utf8'));
}

export function appendRunToLog(path: string, tenant: string, record: RunRecord, recordedBy: string): RunEntry {
  const { run, change, sources, unrecorded, ledger } = record;
  return append<RunEntry>(path, tenant, recordedBy, `run ${run.id}`, { kind: 'run', run, change, sources, unrecorded, ledger }, runProblems);
}

export function appendActionToLog(path: string, tenant: string, record: Declared<ActionRecord>, recordedBy: string): ActionEntry {
  const { action, change, sources, items, ledger } = record;
  return append<ActionEntry>(path, tenant, recordedBy, `action ${action.id}`, { kind: 'action', action, change, sources, items, ledger }, actionProblems);
}

export function appendDeletionToLog(path: string, tenant: string, record: Declared<DeletionRecord>, recordedBy: string): DeletionEntry {
  const { action, change, reason, sources, ledger, removed, outcome, refusal } = record;
  return append<DeletionEntry>(path, tenant, recordedBy, `deletion ${action.id}`, { kind: 'deletion', action, change, reason, sources, ledger, removed, outcome, refusal }, removalProblems);
}

export function appendErasureToLog(path: string, tenant: string, record: Declared<ErasureRecord>, recordedBy: string): ErasureEntry {
  const { action, sources, removed, outcome, refusal } = record;
  return append<ErasureEntry>(path, tenant, recordedBy, `erasure ${action.id}`, { kind: 'erasure', action, sources, removed, outcome, refusal }, removalProblems);
}

function append<E extends LogEntry>(path: string, tenant: string, recordedBy: string, what: string, body: Record<string, unknown>, problemsOf: (o: Record<string, unknown>) => string[]): E {
  const read = existsSync(path) ? readCollectionLogFile(path) : { entries: [], errors: [] };
  if (read.errors.length > 0) throw new Error(`refusing to append to ${path}: reading it reported ${read.errors.length} error(s), the first at line ${read.errors[0]!.line} (${read.errors[0]!.kind})`);
  const last = read.entries.at(-1);
  if (last !== undefined && last.tenant !== tenant) throw new Error(`refusing to append to ${path}: it is tenant ${last.tenant}'s log, not ${tenant}'s`);
  const unhashed = { v: 1, seq: last === undefined ? 0 : last.seq + 1, prev: last?.hash ?? null, tenant, mode: 'shadow', recordedBy, ...body };
  const problems = problemsOf(unhashed);
  if (!nonEmpty(tenant) || !nonEmpty(recordedBy)) problems.push('tenant and recordedBy must be non-empty');
  if (problems.length > 0) throw new Error(`refusing to log ${what}:\n${problems.join('\n')}`);
  const entry = { ...unhashed, hash: sha256Hex(canonicalize(unhashed)) } as unknown as E;
  appendFileSync(path, `${canonicalize(entry)}\n`, 'utf8');
  return entry;
}

export function headsNotInLedger(log: readonly LogEntry[], change: ChangeId, ledger: readonly LedgerEntry[]): (RunEntry | ActionEntry)[] {
  const held = new Map(ledger.map((e) => [e.seq, e.hash]));
  const deletedAt = deletionOf(log, change)?.seq ?? -1;
  return log.filter((e): e is RunEntry | ActionEntry => (e.kind === 'run' || e.kind === 'action') && e.seq > deletedAt && sameChange(e.change, change) && e.ledger.head !== null && held.get(e.ledger.head.seq) !== e.ledger.head.hash);
}

export function deletionOf(log: readonly LogEntry[], change: ChangeId): DeletionEntry | undefined {
  return log.findLast((e): e is DeletionEntry => e.kind === 'deletion' && e.outcome === 'deleted' && sameChange(e.change, change));
}

export const sameChange = (a: ChangeId, b: ChangeId): boolean => a.host === b.host && a.owner === b.owner && a.repo === b.repo && a.number === b.number;

export function actorDiffersUnrecorded(d: ActorDiffers): Unrecorded {
  return { source: 'item', id: d.id, why: 'actor-differs', detail: d.fields.join(', ') };
}
