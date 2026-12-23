import { assertNever } from '../assert-never.ts';
import type { ActorItem, CollectedInput, CollectedItem, CollectionStep, Governance, RunBy, SourceTime, Unreached } from '../input/collected.ts';
import { validateCollectedInput } from '../input/validate.ts';
import { ClaimTracker, parsePlace, recordPlace } from './claims.ts';
import { deriveDimensions, type SnapshotItemEntry } from './derive.ts';
import { ranOnOf } from './ran-on.ts';
import { ciConfigFor } from './ci-config.ts';
import { trustRuleFor } from './trust.ts';
import { PolicyTracker, type DerivedMatch } from './policy.ts';
import { governanceSections, type ActorFact, type EntryBodies, type FoundIn, type ItemEntryRef, type Ref, type EvidenceSnapshot, type SupportedDimensions, type TypedEntry } from './entries.ts';
import { independenceOf } from './independence.ts';
import { canonicalize } from './jcs.ts';
import { formatVersion, skewToleranceSeconds, type EntryKind, type Ledger, type LedgerDeps, type LedgerEntry } from './ledger.ts';
import { supportProblems } from './support.ts';
import { timing } from './timing.ts';

// Builds a PR's ledger from the CLI's collected input (ADR 0003). Each collected
// fact becomes one entry, in recording order, with what core derives: actor
// facts and independence, the snapshot at each approval and at the merge (and a
// revised one when a later run finds something that existed before it), and an
// assessment of each obligation at the head whenever its state changes. Items
// after the merge are recorded like any other (ADR 0008). The governed inputs in force
// are pinned by a `governance` entry right after `opened` and again whenever they
// change; facts that depend on them are re-recorded, never applied backwards
// (ADR 0006). Within one run, reviews and the merge are recorded after the run's
// other items, so a snapshot can cite everything collected with it, and the claims
// read in a governed place come just before them, so they resolve against the
// run's evidence and commits (ADR 0016).
// Time and hashing come from the caller; core reads no clock.

const ref = (e: { readonly seq: number; readonly hash: string }): Ref => ({ seq: e.seq, hash: e.hash });
const itemRef = (e: { readonly id: string; readonly seq: number; readonly hash: string }): ItemEntryRef => ({ id: e.id, ref: ref(e) });

/** Appends one ledger entry per collected fact, with snapshots computed at each approval and at the merge. Throws on invalid input. */
export function buildLedger(input: CollectedInput, deps: LedgerDeps): Ledger {
  const checked = validateCollectedInput(input);
  if (!checked.ok) throw new Error(`collected input is invalid:\n${checked.problems.join('\n')}`);
  const first = input.steps[0];
  if (first === undefined) throw new Error('nothing to record: no collection run or operator action');

  const w = new Writer(input.tenant.id, deps, []);
  w.append('opened', stepTime(first), { change: input.change });
  const state = new State(input.tenant.governed, w.append('governance', stepTime(first), governanceBody(input.tenant.governed, null, deps)));
  recordSteps(w, state, input.steps, deps);
  return { entries: w.entries };
}

/**
 * Records each step: its items, revised snapshots for approvals and the merge, and
 * assessments. The same code runs for a new ledger and for an append (ADR 0008), so
 * building in parts gives the same entries as building at once. Step indexes only
 * tell a step's own approvals from earlier ones.
 */
export function recordSteps(w: Writer, state: State, steps: readonly CollectionStep[], deps: LedgerDeps): void {
  steps.forEach((step, stepIndex) => {
    const recordedAt = stepTime(step);
    if (step.kind === 'governance') {
      changeGovernance(w, state, step.governed, step.id, recordedAt, deps);
      // A change can bring a policy that applies, or alter a participant, so the state at the head can move (ADR 0010).
      assess(w, state, recordedAt, deps);
      return;
    }
    const foundIn: FoundIn = { step: step.kind, id: step.id };
    // ADR 0011, 2026-10-20 amendment: an operator step's declaration goes on each item it records but the actor.
    const declared = step.kind === 'operator' ? { runBy: step.runBy } : {};
    // ADR 0016: each governed place the run read, parsed under the claims section in force, when it holds something new.
    const governedClaims = state.governed.claims;
    const reads =
      step.kind === 'collection' && governedClaims !== undefined
        ? (step.places ?? []).map((r) => parsePlace(r.place, r.text, governedClaims, deps.sha256Hex)).filter((r) => state.claims.changed(r))
        : [];
    // ADR 0009: a run that found nothing new still writes an entry when what it couldn't read changed, so a gap can clear.
    // ADR 0010: a run that reads another head writes an entry too, so a force-push from A to B and back is recorded as A, B, A.
    // ADR 0016: and so does one that reads new claims, which name it.
    if (step.kind === 'collection' && (step.found.length > 0 || reads.length > 0 || gapsKey(step.unreached) !== gapsKey(state.unreached) || step.head !== state.head)) {
      w.append('collection', recordedAt, { run: { id: step.id, start: step.start, end: step.end }, head: step.head, unreached: step.unreached });
      state.unreached = step.unreached;
      state.head = step.head;
    }

    const last = (item: CollectedItem) => item.type === 'review' || item.type === 'merge';
    const recordedThisStep: (SnapshotItemEntry | TypedEntry<'obligation'>)[] = [];
    const recordAll = (items: readonly CollectedItem[]) => {
      for (const item of items) {
        const entry = record(w, state, item, recordedAt, foundIn, stepIndex, declared);
        if (isSnapshotItem(entry) || entry.kind === 'obligation') recordedThisStep.push(entry);
      }
    };
    recordAll(step.found.filter((i) => !last(i)));
    for (const read of reads) {
      const evidence = [...state.items.values()].filter((e): e is TypedEntry<'evidence'> => e.kind === 'evidence').sort((a, b) => a.seq - b.seq);
      for (const e of recordPlace(w, state.claims, read, { evidence, revisions: [...state.revisions.values()] }, recordedAt, foundIn)) recordedThisStep.push(snapshotItem(state, e));
    }
    recordAll(step.found.filter(last));

    // Late collection: a run that found something that existed before an earlier approval, or the merge, revises its snapshot.
    // So does one whose changed paths make a policy in force then apply to it (ADR 0006, 2026-10-15 amendment).
    for (const { entry, step: at } of state.snapshotted) {
      if (at >= stepIndex) continue;
      const late = recordedThisStep.filter((e) => timing(e.at, entry.at) === 'existed');
      const what = entry.kind === 'merge' ? 'the merge' : 'the approval';
      const target = snapshotTarget(entry);
      const had = new Set(latestSnapshotOf(w, entry).obligations.map((o) => o.obligation.id));
      const policies = assessed(state, { at: target.at, commit: target.commit, cutoff: entry.seq }, deps.sha256Hex).obligations.filter((o) => o.obligation.match !== null && !had.has(o.obligation.id));
      if (late.length === 0 && policies.length === 0) continue;
      const reasons = [
        ...(late.length === 0 ? [] : [`found ${late.map((e) => e.id).join(', ')}, which existed before ${what} but was collected after it was recorded`]),
        ...(policies.length === 0 ? [] : [`found changed paths that make ${policies.map((o) => o.obligation.id).join(', ')}, from a policy in force at ${what}, apply to it`]),
      ];
      w.append('snapshot-revised', recordedAt, {
        of: itemRef(entry),
        reason: `Run ${step.id} ${reasons.join(', and ')}.`,
        snapshot: snapshotAt(w, state, target, entry.seq),
      });
    }

    assess(w, state, recordedAt, deps);
  });
}

/**
 * Assessments: each obligation at the head at merge, or before it at the current head, whenever its state there
 * changes (ADR 0010). With the head unknown, or its commit not recorded, there is nothing to assess against, and no
 * assessment is written.
 */
function assess(w: Writer, state: State, recordedAt: string, deps: LedgerDeps): void {
  const target = state.mergeHead ?? state.head;
  const revision = target === null ? undefined : state.revisions.get(target);
  if (target === null || revision === undefined) return;
  for (const { obligation, chain } of assessed(state, null, deps.sha256Hex).obligations) {
    const dimensions = deriveDimensions({ obligation, chain, items: state.snapshotItems, actorAt: state.actorAt, participants: state.participantsAt(Infinity), cutoff: Infinity, revision, match: matchOf(state, obligation) });
    const key = canonicalize({ target, dimensions });
    if (state.lastAssessment.get(obligation.id) === key) continue;
    refuseUnsupported(w, dimensions, target, `assessment of ${obligation.id}`);
    w.append('assessment', recordedAt, { obligation: itemRef(obligation), revision: target, dimensions });
    state.lastAssessment.set(obligation.id, key);
  }
}

/** The same sources unread, whatever their order. */
function gapsKey(unreached: readonly Unreached[]): string {
  return canonicalize([...unreached].sort((a, b) => (a.request < b.request ? -1 : a.request > b.request ? 1 : 0)));
}

function stepTime(step: CollectionStep): string {
  return step.kind === 'collection' ? step.end : step.at;
}

/** ADR 0006: the tenant's label, how the set was approved, and SHA-256 of each section's JCS form. */
export function governanceBody(g: Governance, step: string | null, deps: LedgerDeps): EntryBodies['governance'] {
  // ADR 0016: a claims section is pinned only when there is one, so a ledger pinned before it reads the same.
  const sections = {
    ...Object.fromEntries(governanceSections.map((k) => [k, deps.sha256Hex(canonicalize(g[k]))])),
    ...(g.claims === undefined ? {} : { claims: deps.sha256Hex(canonicalize(g.claims)) }),
  } as EntryBodies['governance']['sections'];
  return { version: g.version, approval: g.approval, sections, step, policies: g.policies };
}

/**
 * A change to the governed inputs: pins the new set, then re-records each actor and
 * participant whose recorded facts it changes. Earlier entries, and snapshots
 * already taken, stay as they were (ADR 0006).
 */
function changeGovernance(w: Writer, s: State, governed: Governance, step: string, at: string, deps: LedgerDeps): void {
  const matches = s.policies.governanceChanged(s.governed.policies, governed.policies);
  s.governed = governed;
  s.governance = w.append('governance', at, governanceBody(governed, step, deps));
  s.governances.push(s.governance);
  const foundIn: FoundIn = { step: 'governance', id: step };
  // ADR 0006, 2026-10-15 amendment: a new or changed policy matches the lists already recorded, going forward.
  recordMatches(w, s, matches, at, foundIn);
  for (const history of [...s.actorHistory.values()]) {
    const was = history.at(-1)!;
    const now = actorFacts({ type: 'actor', id: was.id, account: was.account, app: was.app }, governed);
    if (canonicalize({ human: was.human, ai: was.ai, roles: was.roles }) === canonicalize(now)) continue;
    const e = w.append('actor', at, { id: was.id, account: was.account, app: was.app, ...now, governance: ref(s.governance), foundIn });
    history.push(e);
    s.items.set(e.id, e);
  }
  for (const history of [...s.participantHistory.values()]) {
    const was = history.at(-1)!;
    const knownBy = knownByOf(was.role, was.source, governed);
    if (knownBy === was.knownBy) continue;
    const { v: _v, seq: _s, prev: _p, hash: _h, tenant: _t, mode: _m, kind: _k, recordedAt: _r, recordedBy: _b, ...body } = was;
    const e = w.append('participant', at, { ...body, knownBy, governance: ref(s.governance), foundIn });
    history.push(e);
    s.items.set(e.id, e);
  }
}

/** Appends entries to a chain: a new one, or a ledger's existing entries (ADR 0008). */
export class Writer {
  readonly entries: LedgerEntry[];
  readonly tenantId: string;
  readonly deps: LedgerDeps;
  constructor(tenantId: string, deps: LedgerDeps, existing: readonly LedgerEntry[]) {
    this.tenantId = tenantId;
    this.deps = deps;
    this.entries = [...existing];
  }

  append<K extends EntryKind>(kind: K, recordedAt: string, body: EntryBodies[K]): TypedEntry<K> {
    const seq = this.entries.length;
    const unhashed = {
      v: formatVersion,
      seq,
      prev: this.entries.at(-1)?.hash ?? null,
      tenant: this.tenantId,
      mode: 'shadow',
      kind,
      recordedAt,
      recordedBy: this.deps.recordedBy,
      ...body,
    };
    const entry = { ...unhashed, hash: this.deps.sha256Hex(canonicalize(unhashed)) };
    this.entries.push(entry as unknown as LedgerEntry);
    return entry as unknown as TypedEntry<K>;
  }
}

/** What recording needs to know about the entries so far. An append rebuilds it from them (append.ts). */
export class State {
  /** Every entry recording each actor, oldest first: a governance change can re-record one. */
  readonly actorHistory = new Map<string, TypedEntry<'actor'>[]>();
  readonly participantHistory = new Map<string, TypedEntry<'participant'>[]>();
  readonly items = new Map<string, TypedEntry>();
  readonly revisions = new Map<string, TypedEntry<'revision'>>();
  readonly obligations: TypedEntry<'obligation'>[] = [];
  readonly snapshotItems: SnapshotItemEntry[] = [];
  /** The approvals and the merge, each with the snapshot it carries, and the step that recorded it. */
  readonly snapshotted: { entry: TypedEntry<'review'> | TypedEntry<'merge'>; step: number }[] = [];
  readonly lastAssessment = new Map<string, string>();
  /** What policies have derived so far (ADR 0006, Policies). */
  readonly policies = new PolicyTracker();
  /** What claims in governed places have derived so far (ADR 0016). */
  readonly claims = new ClaimTracker();
  mergeHead: string | null = null;
  /** The head the latest `collection` entry read: the current head, null when unknown (ADR 0010). */
  head: string | null = null;
  /** The sources the latest `collection` entry couldn't read: the gaps now (ADR 0009). */
  unreached: readonly Unreached[] = [];
  governed: Governance;
  governance: TypedEntry<'governance'>;
  /** Every governance entry so far, oldest first: a snapshot reads the one in force at its approval. */
  readonly governances: TypedEntry<'governance'>[];
  constructor(governed: Governance, governance: TypedEntry<'governance'>) {
    this.governed = governed;
    this.governance = governance;
    this.governances = [governance];
  }
  readonly actorAt = (id: string, before: number): TypedEntry<'actor'> | undefined => this.actorHistory.get(id)?.filter((e) => e.seq < before).at(-1);
  participantsAt(before: number): TypedEntry<'participant'>[] {
    return [...this.participantHistory.values()].flatMap((h) => h.filter((e) => e.seq < before).slice(-1));
  }
}

function record(w: Writer, s: State, item: CollectedItem, at: string, foundIn: FoundIn, step: number, declared: { readonly runBy?: RunBy }): TypedEntry {
  switch (item.type) {
    case 'actor': {
      const e = w.append('actor', at, { id: item.id, account: item.account, app: item.app, ...actorFacts(item, s.governed), governance: ref(s.governance), foundIn });
      s.actorHistory.set(item.id, [e]);
      return keep(s, e);
    }
    case 'participant': {
      const { type: _, ...rest } = item;
      const e = w.append('participant', at, { ...rest, knownBy: knownByOf(item.role, item.source, s.governed), governance: ref(s.governance), foundIn });
      s.participantHistory.set(item.id, [e]);
      return keep(s, e);
    }
    case 'commit': {
      const e = w.append('revision', at, {
        sha: item.sha,
        tree: item.tree,
        parents: item.parents,
        at: item.at,
        ...(item.verification !== undefined ? { verification: item.verification } : {}),
        foundIn,
      });
      s.revisions.set(item.sha, e);
      return e;
    }
    case 'changed-paths': {
      const { type: _, ...rest } = item;
      const e = keep(s, w.append('changed-paths', at, { ...rest, foundIn }));
      recordMatches(w, s, s.policies.listRecorded(item, s.governed.policies), at, foundIn);
      return e;
    }
    case 'obligation': {
      const { type: _, link, supersedes, parent, ...rest } = item;
      const entryOf = (id: string | null) => (id === null ? null : itemRef(s.items.get(id) as TypedEntry & { id: string }));
      const e = w.append('obligation', at, { ...rest, link: entryOf(link), match: null, supersedes: entryOf(supersedes), parent: entryOf(parent), foundIn, ...declared });
      s.obligations.push(e);
      return keep(s, e);
    }
    case 'link': {
      const { type: _, subject, ...rest } = item;
      const entryOf = (id: string) => itemRef(s.items.get(id) as TypedEntry & { id: string });
      const body =
        subject.kind === 'ticket' ? subject : { kind: subject.kind, evidence: entryOf(subject.evidence), obligation: entryOf(subject.obligation) };
      return snapshotItem(s, w.append('link', at, { ...rest, subject: body, foundIn, ...declared }));
    }
    case 'authorization': {
      const { type: _, ...rest } = item;
      const obligation = s.items.get(item.obligation) as TypedEntry<'obligation'>;
      const rule = s.governed.authorizationRules.find((r) => r.via === item.via);
      const e = w.append('authorization', at, {
        ...rest,
        rule: rule === undefined ? null : { id: rule.id, role: rule.role },
        governance: ref(s.governance),
        contentHashMatches: obligation.source.contentHash === item.contentHash,
        foundIn,
        ...declared,
      });
      return snapshotItem(s, e);
    }
    case 'claim': {
      const { type: _, at: when, ...rest } = item;
      // A collected claim states no row or checkbox, and declares and resolves nothing (ADR 0016).
      return snapshotItem(s, w.append('claim', at, { ...rest, statement: null, declared: null, pointers: null, revision: null, at: when, foundIn }));
    }
    case 'evidence': {
      const { type: _, kind, ...rest } = item;
      // ADR 0007: the first trust rule in force that the evidence meets. One added later never reaches back.
      const trustRule = trustRuleFor(item, s.governed.trustRules);
      // ADR 0007, 2026-10-15 amendment: every CI-config entry in force that covers it, recorded once in the same way.
      const ciConfig = ciConfigFor(item.run, s.governed.ciConfig);
      return snapshotItem(s, w.append('evidence', at, { ...rest, evidenceKind: kind, ranOn: ranOnOf(item.run), trustRule, ciConfig, governance: ref(s.governance), foundIn }));
    }
    case 'sufficiency': {
      const { type: _, evidence, ...rest } = item;
      // ADR 0007: the first rule in force with no role or a role the judge holds, as the judge's facts stand now.
      const roles = s.actorAt(item.actor, Infinity)?.roles ?? [];
      const rule = s.governed.sufficiencyRules.find((r) => r.role === null || roles.includes(r.role));
      return snapshotItem(
        s,
        w.append('sufficiency', at, {
          ...rest,
          evidence: evidence.map((id) => itemRef(s.items.get(id) as TypedEntry<'evidence'>)),
          rule: rule === undefined ? null : { id: rule.id, role: rule.role },
          governance: ref(s.governance),
          foundIn,
          ...declared,
        }),
      );
    }
    case 'risk-accepted': {
      const { type: _, ...rest } = item;
      return snapshotItem(s, w.append('risk-accepted', at, { ...rest, foundIn, ...declared }));
    }
    case 'correction': {
      const { type: _, corrects, ...rest } = item;
      const target = s.items.get(corrects)!;
      s.claims.retracted(corrects);
      return snapshotItem(s, w.append('correction', at, { ...rest, corrects: itemRef(target as TypedEntry & { id: string }), foundIn, ...declared }));
    }
    case 'review': {
      const { type: _, ...rest } = item;
      if (item.state !== 'approved') return keep(s, w.append('review', at, { ...rest, independence: null, snapshot: null, foundIn }));
      // The snapshot is computed now, from what is recorded now, and never altered (ADR 0003, Time).
      const position = w.entries.length;
      const e = w.append('review', at, {
        ...rest,
        independence: independenceOf(s.participantsAt(position), item.reviewer),
        snapshot: snapshotAt(w, s, { id: item.id, at: item.at, commit: item.commit! }, position),
        foundIn,
      });
      s.snapshotted.push({ entry: e, step });
      return keep(s, e);
    }
    case 'merge': {
      const { type: _, ...rest } = item;
      s.mergeHead = item.headAtMerge;
      // The state at merge, computed now and never altered (ADR 0008). Late collection revises it.
      const position = w.entries.length;
      const e = w.append('merge', at, { ...rest, snapshot: snapshotAt(w, s, { id: item.id, at: item.at, commit: item.headAtMerge }, position), foundIn });
      s.snapshotted.push({ entry: e, step });
      return keep(s, e);
    }
    default:
      return assertNever(item);
  }
}

/**
 * Records policy matches, each followed by the obligation version it creates (ADR 0006, Policies). The
 * obligation has no source time: it applies by revision (2026-10-15 amendment).
 */
function recordMatches(w: Writer, s: State, matches: readonly DerivedMatch[], at: string, foundIn: FoundIn): void {
  for (const m of matches) {
    const contentHash = w.deps.sha256Hex(m.policy.text);
    const match = keep(
      s,
      w.append('policy-match', at, {
        id: m.id,
        policy: { id: m.policy.id, version: m.policy.version, contentHash },
        revision: m.list.revision,
        changedPaths: itemRef(s.items.get(m.list.id) as TypedEntry<'changed-paths'>),
        paths: m.paths,
        governance: ref(s.governance),
        foundIn,
      }),
    );
    if (m.obligation === null) continue;
    const supersedes = m.obligation.supersedes === null ? null : itemRef(s.items.get(m.obligation.supersedes) as TypedEntry<'obligation'>);
    const o = w.append('obligation', at, {
      id: m.obligation.id,
      source: { system: 'policy', key: m.policy.id, part: 'text', contentHash },
      text: m.policy.text,
      link: null,
      match: itemRef(match),
      supersedes,
      parent: null,
      splitBy: null,
      at: { basis: 'unknown' },
      foundIn,
    });
    s.obligations.push(o);
    keep(s, o);
  }
}

function keep<E extends TypedEntry>(s: State, e: E): E {
  if ('id' in e && typeof e.id === 'string') s.items.set(e.id, e);
  return e;
}

function snapshotItem<E extends SnapshotItemEntry>(s: State, e: E): E {
  s.snapshotItems.push(e);
  return keep(s, e);
}

function isSnapshotItem(e: TypedEntry): e is SnapshotItemEntry {
  return (
    e.kind === 'authorization' || e.kind === 'claim' || e.kind === 'evidence' || e.kind === 'link' || e.kind === 'sufficiency' || e.kind === 'risk-accepted' || e.kind === 'correction'
  );
}

type Assessed = { readonly obligation: TypedEntry<'obligation'>; readonly chain: readonly string[] };

/** Where a snapshot is taken: the time and commit of the approval or the merge, and the position it is recorded at. */
type AssessedAt = { readonly at: SourceTime; readonly commit: string; readonly cutoff: number };

/**
 * The obligation versions to assess (ADR 0006): for each criterion, its latest
 * version, replaced by its parts once it is split. Against an approval or the
 * merge, a ticket's versions, links, and parts count by time: only those whose
 * time isn't after it, and those whose timing is unknown are used and returned so
 * the snapshot can list them. A policy's versions count by revision (2026-10-15
 * amendment): a version counts if it matched the commit or a head recorded before
 * it, and was recorded before the approval or held by the governance then in force,
 * so a policy added or changed later never reaches back.
 */
function assessed(s: State, target: AssessedAt | null, sha256Hex: (text: string) => string): { obligations: Assessed[]; timingUnknown: TypedEntry<'obligation'>[] } {
  const approvalAt = target?.at ?? null;
  const counts = (at: SourceTime) => approvalAt === null || timing(at, approvalAt) !== 'after';
  const unknownTiming = (at: SourceTime) => approvalAt !== null && timing(at, approvalAt) === 'timing-unknown';
  const linkCounts = (o: TypedEntry<'obligation'>) => o.link === null || counts((s.items.get(o.link.id) as TypedEntry<'link'>).at);
  const policyCounts = policyVersionCounts(s, target, sha256Hex);

  const rootOf = new Map<string, string>();
  const chains = new Map<string, TypedEntry<'obligation'>[]>();
  for (const o of s.obligations) {
    if (o.parent !== null) continue;
    const root = o.supersedes === null ? o.id : rootOf.get(o.supersedes.id)!;
    rootOf.set(o.id, root);
    chains.set(root, [...(chains.get(root) ?? []), o]);
  }
  const obligations: Assessed[] = [];
  const timingUnknown: TypedEntry<'obligation'>[] = [];
  for (const versions of chains.values()) {
    const chosen = versions.filter((v) => (v.match === null ? counts(v.at) && linkCounts(v) : policyCounts(v))).at(-1);
    if (chosen === undefined) continue;
    const parts = s.obligations.filter((o) => o.parent?.id === chosen.id && counts(o.at));
    const used = parts.length > 0 ? parts : [chosen];
    for (const o of used) {
      obligations.push({ obligation: o, chain: o.parent === null ? versions.map((v) => v.id) : [o.id] });
      if (o.match === null && unknownTiming(o.at)) timingUnknown.push(o);
    }
  }
  return { obligations, timingUnknown };
}

/** Whether a policy's obligation version counts at a snapshot (ADR 0006, 2026-10-15 amendment). Every version counts at the head. */
function policyVersionCounts(s: State, target: AssessedAt | null, sha256Hex: (text: string) => string): (v: TypedEntry<'obligation'>) => boolean {
  if (target === null) return () => true;
  const at = s.revisions.get(target.commit)?.seq ?? -1;
  const inForce = s.governances.filter((g) => g.seq < target.cutoff).at(-1)?.policies ?? [];
  const matches = [...s.items.values()].filter((e): e is TypedEntry<'policy-match'> => e.kind === 'policy-match');
  return (v) =>
    (v.seq < target.cutoff || inForce.some((p) => p.id === v.source.key && sha256Hex(p.text) === v.source.contentHash)) &&
    matches.some((m) => m.policy.id === v.source.key && m.policy.contentHash === v.source.contentHash && (s.revisions.get(m.revision)?.seq ?? Infinity) <= at);
}

/** The match a policy's obligation version cites, or null for any other obligation. */
function matchOf(s: State, o: TypedEntry<'obligation'>): TypedEntry<'policy-match'> | null {
  return o.match === null ? null : (s.items.get(o.match.id) as TypedEntry<'policy-match'>);
}

/** The latest snapshot of an approval or the merge: the latest revision of it, or the one it was recorded with. */
function latestSnapshotOf(w: Writer, e: TypedEntry<'review'> | TypedEntry<'merge'>): EvidenceSnapshot {
  const revised = (w.entries as unknown as readonly TypedEntry[]).filter((x): x is TypedEntry<'snapshot-revised'> => x.kind === 'snapshot-revised' && x.of.id === e.id).at(-1);
  return revised?.snapshot ?? e.snapshot!;
}

/** What a snapshot is taken at: an approval of its commit, or the merge of the head at merge. */
type SnapshotTarget = { readonly id: string; readonly at: SourceTime; readonly commit: string };

function snapshotTarget(e: TypedEntry<'review'> | TypedEntry<'merge'>): SnapshotTarget {
  return { id: e.id, at: e.at, commit: e.kind === 'merge' ? e.headAtMerge : e.commit! };
}

/**
 * The snapshot for an approval or the merge, from everything recorded so far (ADR
 * 0003, Time; ADR 0008). `cutoff` is the approval's or the merge's position: actor
 * facts and participants recorded from there on don't count, so a later governance
 * change never improves it (ADR 0006).
 */
function snapshotAt(w: Writer, s: State, target: SnapshotTarget, cutoff: number): EvidenceSnapshot {
  const commit = target.commit;
  const timed = s.snapshotItems.map((e) => ({ e, t: timing(e.at, target.at) }));
  const existed = timed.filter((x) => x.t === 'existed').map((x) => x.e);
  const revision = s.revisions.get(commit)!;
  const { obligations: versions, timingUnknown } = assessed(s, { at: target.at, commit, cutoff }, w.deps.sha256Hex);
  const participants = s.participantsAt(cutoff);
  const obligations = versions.map(({ obligation, chain }) => {
    const dimensions = deriveDimensions({ obligation, chain, items: existed, actorAt: s.actorAt, participants, cutoff, revision, match: matchOf(s, obligation) });
    refuseUnsupported(w, dimensions, commit, `snapshot of ${obligation.id} for ${target.id}`);
    return { obligation: itemRef(obligation), dimensions };
  });
  return {
    revision: commit,
    skewToleranceSeconds,
    existed: existed.map(itemRef),
    timingUnknown: [...timed.filter((x) => x.t === 'timing-unknown').map((x) => x.e), ...timingUnknown].map(itemRef),
    obligations,
  };
}

function refuseUnsupported(w: Writer, dimensions: SupportedDimensions, sha: string, what: string): void {
  const problems = supportProblems(dimensions, sha, w.entries);
  if (problems.length > 0) throw new Error(`refusing to record the ${what} without its support (ADR 0003):\n${problems.join('\n')}`);
}

/** ADR 0003, Participants: the platform names the author; only a governed source establishes anything else. */
function knownByOf(role: TypedEntry<'participant'>['role'], source: string, governed: Governance): TypedEntry<'participant'>['knownBy'] {
  return role === 'author' ? 'platform' : governed.prompterSources.includes(source) ? 'governed-source' : 'producer-claim';
}

/** ADR 0003, Actors: a governed roster states both facts and any roles; a bot account is human no; a governed app list states AI. */
function actorFacts(item: ActorItem, governed: Governance): { human: ActorFact; ai: ActorFact; roles: readonly string[] } {
  const rostered = governed.roster.find((r) => r.actor === item.id);
  if (rostered !== undefined) {
    const why = "On the tenant's governed roster.";
    return { human: { value: rostered.human, basis: 'governed-roster', why }, ai: { value: rostered.ai, basis: 'governed-roster', why }, roles: rostered.roles };
  }
  if (item.account === 'bot' && item.app !== null) {
    const human: ActorFact = { value: 'no', basis: 'platform-bot-account', why: 'A platform bot account.' };
    if (governed.aiApps.includes(item.app)) {
      return { human, ai: { value: 'yes', basis: 'governed-ai-apps', why: `Its app, ${item.app}, is on the tenant's governed list of AI apps.` }, roles: [] };
    }
    if (governed.automationApps.includes(item.app)) {
      return { human, ai: { value: 'no', basis: 'governed-automation-apps', why: `Its app, ${item.app}, is on the tenant's governed list of automation that isn't AI.` }, roles: [] };
    }
    return { human, ai: { value: 'unknown', basis: 'none', why: `Its app, ${item.app}, is on no governed list.` }, roles: [] };
  }
  const account = item.account === 'unknown' ? 'An account of unknown type' : 'A user account';
  return {
    human: { value: 'unknown', basis: 'none', why: `${account}, on no governed roster. Platform data doesn't establish that a human uses it.` },
    ai: { value: 'unknown', basis: 'none', why: `${account}, on no governed roster or app list.` },
    roles: [],
  };
}
