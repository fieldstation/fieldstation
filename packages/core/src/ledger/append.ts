import type { CollectedInput } from '../input/collected.ts';
import { validateCollectedInput, type RecordedBefore, type RecordedObligation } from '../input/validate.ts';
import { governanceBody, recordSteps, State, Writer } from './build.ts';
import { PolicyTracker } from './policy.ts';
import type { TypedEntry } from './entries.ts';
import { canonicalize } from './jcs.ts';
import type { LedgerError } from './jsonl.ts';
import { formatVersion, type Ledger, type LedgerDeps, type LedgerEntry } from './ledger.ts';

// Extends a ledger with new steps by resuming from its entries (ADR 0008). The
// ledger is the source: core rebuilds its working state from the entries and
// records the new steps with the same code that builds a ledger, so earlier
// entries are never recomputed or rewritten, and building in parts gives the same
// entries as building at once. The governed inputs aren't in the ledger, only
// their hashes (ADR 0006), so the caller supplies them and core checks them.

/**
 * Records `input.steps` after a ledger's entries and returns only the new entries.
 * `input.tenant.governed` is the set in force at the ledger's end. Throws, appending
 * nothing, for a ledger with read errors or entries of another format version, for
 * another change or tenant, for governed inputs that don't match the latest
 * `governance` entry (unless the steps begin with a governance change), and for
 * steps that aren't valid after what the ledger records, such as a recorded item
 * ID used again or a second merge.
 */
export function appendToLedger(ledger: Ledger & { readonly errors?: readonly LedgerError[] }, input: CollectedInput, deps: LedgerDeps): readonly LedgerEntry[] {
  const errors = ledger.errors ?? [];
  if (errors.length > 0) {
    throw new Error(`refusing to append to a ledger with read errors (ADR 0008): ${errors.map((e) => `line ${e.line}: ${e.kind}`).join('; ')}`);
  }
  const entries = ledger.entries as unknown as readonly TypedEntry[];
  const opened = entries[0];
  if (opened?.kind !== 'opened') throw new Error('refusing to append: the ledger has no opened entry');
  const newer = entries.find((e) => e.v !== formatVersion);
  if (newer !== undefined) throw new Error(`refusing to append: entry ${newer.seq} has format version ${String(newer.v)}, and this writer writes ${formatVersion}`);
  if (opened.tenant !== input.tenant.id) throw new Error(`refusing to append: the ledger is tenant ${opened.tenant}'s, not ${input.tenant.id}'s`);
  if (canonicalize(opened.change) !== canonicalize(input.change)) throw new Error('refusing to append: the ledger records another change');

  const governance = entries.filter((e): e is TypedEntry<'governance'> => e.kind === 'governance').at(-1)!;
  if (input.steps[0]?.kind !== 'governance') {
    const supplied = governanceBody(input.tenant.governed, governance.step, deps);
    const recorded = { version: governance.version, approval: governance.approval, sections: governance.sections };
    if (canonicalize({ version: supplied.version, approval: supplied.approval, sections: supplied.sections }) !== canonicalize(recorded)) {
      throw new Error(
        `refusing to append: the governed inputs supplied (${supplied.version}) don't match those the ledger has in force (${governance.version}, entry ${governance.seq}); record a governance change first (ADR 0008)`,
      );
    }
  }

  const checked = validateCollectedInput(input, recordedBefore(entries));
  if (!checked.ok) throw new Error(`collected input is invalid as an append to this ledger:\n${checked.problems.join('\n')}`);

  const w = new Writer(opened.tenant, deps, ledger.entries);
  recordSteps(w, stateFrom(entries, input), input.steps, deps);
  return w.entries.slice(entries.length);
}

/** The working state the builder would have after writing these entries. */
function stateFrom(entries: readonly TypedEntry[], input: CollectedInput): State {
  const governance = entries.filter((e): e is TypedEntry<'governance'> => e.kind === 'governance').at(-1)!;
  const s = new State(input.tenant.governed, governance);
  s.governances.length = 0;
  s.governances.push(...entries.filter((e): e is TypedEntry<'governance'> => e.kind === 'governance'));
  seedPolicies(s.policies, entries);
  for (const e of entries) {
    if ('id' in e && typeof e.id === 'string') s.items.set(e.id, e);
    switch (e.kind) {
      case 'actor':
        s.actorHistory.set(e.id, [...(s.actorHistory.get(e.id) ?? []), e]);
        break;
      case 'participant':
        s.participantHistory.set(e.id, [...(s.participantHistory.get(e.id) ?? []), e]);
        break;
      case 'revision':
        s.revisions.set(e.sha, e);
        break;
      case 'obligation':
        s.obligations.push(e);
        break;
      case 'claim':
        s.claims.claimRecorded(e);
        s.snapshotItems.push(e);
        break;
      case 'correction':
        s.claims.retracted(e.corrects.id);
        s.snapshotItems.push(e);
        break;
      case 'claims-read':
        s.claims.readRecorded(e);
        break;
      case 'authorization':
      case 'evidence':
      case 'link':
      case 'sufficiency':
      case 'risk-accepted':
        s.snapshotItems.push(e);
        break;
      // Approvals and the merge from earlier calls: any later step can revise their snapshots.
      case 'review':
        if (e.snapshot !== null) s.snapshotted.push({ entry: e, step: -1 });
        break;
      case 'merge':
        s.mergeHead = e.headAtMerge;
        s.snapshotted.push({ entry: e, step: -1 });
        break;
      case 'collection':
        s.unreached = e.unreached;
        s.head = e.head;
        break;
      case 'assessment':
        s.lastAssessment.set(e.obligation.id, canonicalize({ target: e.revision, dimensions: e.dimensions }));
        break;
      default:
        break;
    }
  }
  return s;
}

/** What policies have derived in these entries (ADR 0006, Policies): the lists, each policy's versions, and its matches. */
function seedPolicies(t: PolicyTracker, entries: readonly TypedEntry[]): void {
  for (const e of entries) {
    if (e.kind === 'changed-paths') t.lists.push({ id: e.id, revision: e.revision, paths: e.paths });
    if (e.kind === 'policy-match') t.matchCount.set(e.policy.id, (t.matchCount.get(e.policy.id) ?? 0) + 1);
    if (e.kind === 'obligation' && e.match !== null) t.versions.set(e.source.key, [...(t.versions.get(e.source.key) ?? []), { id: e.id, text: e.text }]);
  }
}

/** What the validator needs to know about the ledger to check the new steps against it. */
function recordedBefore(entries: readonly TypedEntry[]): RecordedBefore {
  const of = <K extends TypedEntry['kind']>(kind: K) => entries.filter((e): e is TypedEntry<K> => e.kind === kind);
  const tickets = new Map<string, string[]>();
  for (const l of of('link')) {
    if (l.subject.kind !== 'ticket') continue;
    const key = `${l.subject.system} ${l.subject.key}`;
    tickets.set(key, [...(tickets.get(key) ?? []), l.id]);
  }
  return {
    ids: new Set(entries.flatMap((e) => ('id' in e && typeof e.id === 'string' ? [e.id] : []))),
    actors: new Set(of('actor').map((e) => e.id)),
    obligations: new Map(
      of('obligation').map((o): [string, RecordedObligation] => [o.id, { system: o.source.system, key: o.source.key, part: o.source.part, contentHash: o.source.contentHash, isPart: o.parent !== null }]),
    ),
    superseded: new Set(of('obligation').flatMap((o) => (o.supersedes === null ? [] : [o.supersedes.id]))),
    split: new Set(of('obligation').flatMap((o) => (o.parent === null ? [] : [o.parent.id]))),
    evidence: new Set(of('evidence').map((e) => e.id)),
    suites: new Map(of('evidence').flatMap((e) => ((e.run.source === 'actions' || e.run.source === 'app-check-run') && e.run.suite !== null ? [[e.run.suite, e.run.sha] as const] : []))),
    tickets,
    links: new Set(of('link').map((e) => e.id)),
    commits: new Set(of('revision').map((e) => e.sha)),
    approvals: new Set(of('review').flatMap((e) => (e.state === 'approved' ? [e.id] : []))),
    // A run that found nothing for this PR leaves no entry, so its ID isn't known here.
    stepIds: new Set([
      ...of('collection').map((e) => e.run.id),
      ...entries.flatMap((e) => ('foundIn' in e ? [e.foundIn.id] : [])),
      ...of('governance').flatMap((e) => (e.step === null ? [] : [e.step])),
    ]),
    lastStepEnd: entries.at(-1)!.recordedAt,
    merged: of('merge').length > 0,
    policies: () => {
      const t = new PolicyTracker();
      seedPolicies(t, entries);
      return t;
    },
  };
}
