import { summaryLabel } from '../evidence/summary-label.ts';
import type { EvidenceDimensions } from '../evidence/dimensions.ts';
import type { EvidenceSnapshot, ActorFact, Ref, SupportedDimensions, TypedEntry } from '../ledger/entries.ts';
import type { Affects, SourceTime } from '../input/collected.ts';
import { attemptKeyOf, sameCheck } from '../ledger/attempts.ts';
import { coversRun } from '../ledger/ci-config.ts';
import { judgmentsOf, offeredEvidence, type SufficiencyCondition } from '../ledger/derive.ts';
import { establishedPrompters, independenceOf } from '../ledger/independence.ts';
import { declaredRunBy } from '../ledger/run-by.ts';
import type { LedgerError } from '../ledger/jsonl.ts';
import type { Ledger } from '../ledger/ledger.ts';
import { canonicalize } from '../ledger/jcs.ts';
import { timing, type Timing } from '../ledger/timing.ts';
import { unmetTrustConditions, meetsRecordedRule, type TrustCondition } from '../ledger/trust.ts';
import { utcSeconds } from '../time/utc.ts';
import { ciConfigEditOf } from './ci-config-edit.ts';
import { unresolvedDimensions } from './resolved.ts';
import type {
  ActorFacts,
  Answer,
  CommitPresence,
  ApprovalsFacts,
  AuthorizationCondition,
  EvidenceAtApprovalFacts,
  Fact,
  GapFacts,
  JudgmentFacts,
  Notice,
  ObligationState,
  PolicyFacts,
  PosterFacts,
  RequiredFacts,
  RetractedRiskAcceptance,
  RecordedRetraction,
  Retraction,
  RiskAcceptance,
  Snapshot,
  UnresolvedFacts,
} from './auditor-report.ts';

// The facts a report states about a ledger's entries, shared by the auditor report
// (at the merge) and the handoff report (at the current head; ADR 0010). What depends
// on where the report reads the state is a `Cut`: the auditor report's is the merge's
// latest snapshot. Values come from what the ledger records. An actor's facts are those
// recorded before the item that names them: a governance change recorded later never
// improves them (ADR 0006).

export type ReadLedger = Ledger & { readonly errors?: readonly LedgerError[] };
export type SnapshotItemEntry = TypedEntry<'authorization' | 'claim' | 'evidence' | 'link' | 'sufficiency' | 'risk-accepted' | 'correction'>;
export type ApprovalEntry = TypedEntry<'review'> & { readonly snapshot: EvidenceSnapshot; readonly commit: string };

/** Where a report reads the state: which items it holds, the obligations' dimensions there, and the position facts are recorded before. */
export type Cut = {
  /** Actor facts, participants, and governance count when recorded before this position. */
  readonly seq: number;
  /** The head the state is assessed at. */
  readonly head: string;
  /** The items the state holds. */
  readonly existed: ReadonlySet<string>;
  /** An item's timing against the cut. */
  readonly timing: (at: SourceTime) => Timing;
  /** Each obligation in the state, with its dimensions. */
  readonly dimensions: ReadonlyMap<string, SupportedDimensions>;
  /** What the reasons call the state: the state at merge, or at the head. */
  readonly at: 'merge' | 'head';
  /** Why an obligation in the state has no dimensions, when it can (an unknown head); null otherwise. */
  readonly unassessed: string | null;
};

export const ref = (e: { readonly seq: number; readonly hash: string }): Ref => ({ seq: e.seq, hash: e.hash });
export const itemRef = (e: { readonly id: string; readonly seq: number; readonly hash: string }) => ({ id: e.id, ref: ref(e) });
export const lowerFirst = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);
export const list = (xs: readonly string[]) => (xs.length <= 1 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)!}`);

export function ledgerFacts(read: ReadLedger) {
  const entries = read.entries as unknown as readonly TypedEntry[];
  const errors = read.errors ?? [];
  const of = <K extends TypedEntry['kind']>(kind: K) => entries.filter((e): e is TypedEntry<K> => e.kind === kind);

  // A governance change can re-record an actor or a participant (ADR 0006).
  const actorBefore = (id: string, seq: number) => of('actor').filter((a) => a.id === id && a.seq < seq).at(-1);
  /** Each participant as last recorded before a position. */
  const participantsBefore = (seq: number) => [...new Map(of('participant').filter((p) => p.seq < seq).map((p) => [p.id, p])).values()];
  const participants = participantsBefore(Infinity);
  /** Who posted a commit status, compared with the PR author as recorded (ADR 0007, 2026-10-15 amendment). */
  const posterOf = (e: TypedEntry<'evidence'>): PosterFacts | null => {
    if (e.run.source !== 'status') return null;
    if (e.poster === null) return { actor: null, isAuthor: 'unknown', why: "The platform reports no account for the poster, so whether it is the PR's author isn't established.", support: [] };
    const posterEntry = of('actor').filter((a) => a.id === e.poster).at(-1);
    const actorRefs = posterEntry === undefined ? [] : [ref(posterEntry)];
    const prAuthor = participants.find((p) => p.role === 'author' && p.knownBy === 'platform' && p.actor !== null);
    if (prAuthor === undefined) return { actor: e.poster, isAuthor: 'unknown', why: "No PR author account is recorded to compare with, so whether the poster is the PR's author isn't established.", support: actorRefs };
    return prAuthor.actor === e.poster
      ? { actor: e.poster, isAuthor: 'yes', why: "It is the PR's author, as the platform records it.", support: [...actorRefs, ref(prAuthor)] }
      : {
          actor: e.poster,
          isAuthor: 'no',
          why: `It isn't the PR's author, ${prAuthor.actor}, as the platform records it. That doesn't make the result independent of the change: whoever posts a status chooses what it says.`,
          support: [...actorRefs, ref(prAuthor)],
        };
  };
  const reviews = of('review');
  const approvals = reviews.filter((r): r is ApprovalEntry => r.state === 'approved' && r.snapshot !== null && r.commit !== null);
  const items = entries.filter(isSnapshotItem);
  const corrections = of('correction');
  const retractedBy = (id: string) => corrections.find((c) => c.corrects.id === id && c.action === 'retract')?.id ?? null;
  /** A correction as the reports state it: who retracted, with their facts, when, and why (ADR 0011). */
  const retractionOf = (c: TypedEntry<'correction'>): RecordedRetraction => ({
    id: c.id,
    ref: ref(c),
    actor: c.actor,
    actorFacts: c.actor === null ? null : actFacts(c.actor, c),
    runBy: declaredRunBy(c),
    at: c.at,
    reason: c.reason,
  });
  /** A link's or evidence's retraction: always an operator's act, since core derives retractions only of the claims it derived (ADR 0016). */
  const retraction = (id: string): Retraction | null => {
    const c = corrections.find((x) => x.corrects.id === id && x.action === 'retract');
    return c === undefined || c.actor === null ? null : { ...retractionOf(c), actor: c.actor, actorFacts: actFacts(c.actor, c) };
  };
  /** The retraction of an item that the state holds, if any. */
  const retractedIn = (cut: Cut, id: string) => corrections.find((c) => c.corrects.id === id && c.action === 'retract' && cut.existed.has(c.id))?.id ?? null;
  const obligationById = new Map(of('obligation').map((o) => [o.id, o]));
  const evidenceById = new Map(of('evidence').map((e) => [e.id, e]));
  /** Whether the evidence with this ID, if it is readable, is another attempt of e's check (ADR 0007, 2026-10-15 amendment, reruns). */
  const isAttemptOf = (id: string, e: TypedEntry<'evidence'>) => {
    const other = evidenceById.get(id);
    return other !== undefined && sameCheck(other, e);
  };
  /** Earlier versions of a criterion, newest first (ADR 0006, Versions). */
  const earlierVersions = (o: TypedEntry<'obligation'>) => {
    const out: TypedEntry<'obligation'>[] = [];
    for (let at = o.supersedes; at !== null; ) {
      const prev = obligationById.get(at.id)!;
      out.push(prev);
      at = prev.supersedes;
    }
    return out;
  };
  const seconds = (r: TypedEntry<'review'>) => (r.at.basis === 'unknown' ? null : utcSeconds(r.at.time));
  /**
   * Every dismissal of an approval, then every later review by its reviewer that replaces it (ADR 0003, ADR 0005).
   * A request for changes is withdrawn the same way (ADR 0015).
   */
  const withdrawalsOf = (approval: TypedEntry<'review'>) => {
    const t = seconds(approval);
    const replaces = (r: TypedEntry<'review'>) => {
      if (approval.reviewer === null || r.reviewer !== approval.reviewer || (r.state !== 'approved' && r.state !== 'changes-requested') || r === approval) return false;
      const u = seconds(r);
      return t !== null && u !== null && (u > t || (u === t && r.seq > approval.seq));
    };
    return [
      ...reviews.filter((r) => r.state === 'dismissed' && r.dismisses === approval.id).map((r) => ({ state: 'dismissed' as const, by: r })),
      ...reviews.filter(replaces).map((r) => ({ state: 'replaced' as const, by: r })),
    ];
  };
  const revised = (review: string) => of('snapshot-revised').filter((s) => s.of.id === review);
  const revisions = of('revision');

  /** ADR 0011, 2026-10-20 amendment: why an act's declaration keeps it from counting. Only `person` counts. */
  const notDeclaredPerson = (e: TypedEntry<'authorization'> | TypedEntry<'sufficiency'>) =>
    declaredRunBy(e) === 'agent'
      ? 'its operator declared that an agent ran the command, not a person'
      : 'no declaration of who ran the command is recorded, as for any act recorded before Fieldstation asked for one, so it reads unknown, not person';

  // --- 2. What is required, and who set it ---
  const linkGap = linkGapSentence;
  /**
   * ADR 0006, Authorization: the conditions an authorization doesn't meet for this version in the state. As in
   * the merge snapshot (ADR 0008), it and any retraction count only if the state holds them, and the authorizer's
   * facts and the participants are those recorded before the cut.
   */
  const authorizerBefore = (a: TypedEntry<'authorization'>, cut: Cut) => actorBefore(a.actor, Math.min(a.seq, cut.seq));
  const unmetBy = (a: TypedEntry<'authorization'>, version: string, cut: Cut): AuthorizationCondition[] => {
    const actor = authorizerBefore(a, cut);
    const unmet: AuthorizationCondition[] = [];
    if (!cut.existed.has(a.id)) unmet.push('not-before-merge');
    if (retractedIn(cut, a.id) !== null) unmet.push('retracted');
    if (a.rule === null) unmet.push('no-governed-rule');
    if (a.obligation !== version || !a.contentHashMatches) unmet.push('other-content');
    if (actor?.human.value !== 'yes') unmet.push('authorizer-not-human');
    if (a.rule?.role != null && !(actor?.roles ?? []).includes(a.rule.role)) unmet.push('authorizer-lacks-role');
    if (independenceOf(participantsBefore(cut.seq), a.actor).value === 'not-independent') unmet.push('authorizer-not-independent');
    if (a.via === 'operator' && declaredRunBy(a) !== 'person') unmet.push('run-by-not-person');
    return unmet;
  };
  const conditionText = (c: AuthorizationCondition, a: TypedEntry<'authorization'>, version: string, cut: Cut): string => {
    const actor = authorizerBefore(a, cut);
    switch (c) {
      case 'not-before-merge':
        return `it isn't established as before the merge (its timing against the merge is ${cut.timing(a.at)})`;
      case 'retracted':
        return `it was retracted${cut.at === 'merge' ? ' before the merge' : ''} by ${retractedIn(cut, a.id)!}`;
      case 'no-governed-rule':
        return `${a.via} was no governed authorization rule when it was recorded`;
      case 'other-content':
        return a.obligation !== version ? `it authorized ${a.obligation}, another version of the text, not ${version}` : "its content hash isn't this version's";
      case 'authorizer-not-human':
        return `${a.actor}'s human fact was ${actor?.human.value ?? 'unknown'} when it was recorded, not yes`;
      case 'authorizer-lacks-role':
        return `${a.actor} didn't hold the role ${a.rule?.role ?? ''} that rule ${a.rule?.id ?? ''} needs`;
      case 'authorizer-not-independent':
        return `${a.actor} isn't independent of the change (${lowerFirst(independenceOf(participantsBefore(cut.seq), a.actor, 'authorizer').why.replace(/\.$/, ''))})`;
      case 'run-by-not-person':
        return notDeclaredPerson(a);
    }
  };

  const linkFacts = (link: TypedEntry<'link'> | undefined) =>
    link === undefined ? null : { id: link.id, ref: ref(link), via: link.via, actor: link.actor, at: link.at, removed: retraction(link.id) };

  /** Question 2's policies (ADR 0006, 2026-10-15 amendment): in force at the cut, or withdrawn with an obligation. */
  const policiesAt = (cut: Cut) => {
    const governanceAt = of('governance').filter((g) => g.seq < cut.seq).at(-1)!;
    const headSeq = revisions.find((r) => r.sha === cut.head)?.seq ?? -1;
    // A head is a commit a collection run read as the PR's head (ADR 0010), or the cut's own. A merge base, a review's
    // commit, evidence's SHA, or the landed commit is recorded as a revision too, but isn't a head (ADR 0006, 2026-10-20 amendment).
    const readAsHead = new Set([cut.head, ...of('collection').flatMap((c) => (c.head === null ? [] : [c.head]))]);
    const heads = revisions.filter((r) => r.seq <= headSeq && readAsHead.has(r.sha));
    const policyObligations = (id: string) => of('obligation').filter((o) => o.match !== null && o.source.key === id);
    // A policy withdrawn before the cut is listed if its obligation was recorded before it; one added later isn't.
    const policyIds = [...new Set([...governanceAt.policies.map((p) => p.id), ...of('obligation').flatMap((o) => (o.match === null || o.seq > cut.seq ? [] : [o.source.key]))])];
    const policies: PolicyFacts[] = policyIds.map((id) => {
      const inForce = governanceAt.policies.find((p) => p.id === id);
      const derived = policyObligations(id);
      // A version split into parts is in the state through them (ADR 0006, Compound criteria).
      const partsInState = (o: TypedEntry<'obligation'>) => of('obligation').filter((p) => p.parent?.id === o.id && cut.dimensions.has(p.id));
      const inState = derived.filter((o) => cut.dimensions.has(o.id) || partsInState(o).length > 0);
      const matched = of('policy-match').filter((m) => m.policy.id === id && heads.some((h) => h.sha === m.revision));
      const version = inForce?.version ?? (entries[derived.at(-1)!.match!.ref.seq] as TypedEntry<'policy-match'>).policy.version;
      const withdrawn = inForce === undefined ? { ref: ref(governanceAt) } : null;
      if (inState.length > 0) {
        return {
          id,
          version,
          applies: {
            value: 'applies',
            why: `Its obligation ${list(inState.map((o) => (cut.dimensions.has(o.id) ? o.id : `${o.id}, through its parts ${list(partsInState(o).map((p) => p.id))},`)))} is in the state ${cut.at === 'merge' ? 'at merge' : 'at the head'}: it matched ${list([...new Set(matched.map((m) => m.revision))])}. Once matched, a policy stays applicable.`,
            support: [...inState.flatMap((o) => [ref(o), ...partsInState(o).map(ref)]), ...matched.map(ref)],
          },
          matched: matched.map((m) => ({ id: m.id, ref: ref(m), revision: m.revision, paths: m.paths })),
          withdrawn,
        };
      }
      const lists = of('changed-paths');
      const missing = heads.filter((h) => !lists.some((c) => c.revision === h.sha));
      const cutOff = heads.filter((h) => !missing.includes(h) && !lists.some((c) => c.revision === h.sha && c.complete));
      const complete = lists.filter((c) => c.complete && heads.some((h) => h.sha === c.revision));
      const applies: PolicyFacts['applies'] =
        missing.length === 0 && cutOff.length === 0
          ? { value: 'does-not-apply', why: `Every head up to the ${cut.at === 'merge' ? 'merged' : 'current'} one has a complete list of changed paths, and none matched its selector.`, support: [ref(governanceAt), ...complete.map(ref)] }
          : {
              value: 'unknown',
              why: [
                ...(missing.length === 0 ? [] : [`No changed paths are recorded for ${list(missing.map((h) => h.sha))}.`]),
                ...(cutOff.length === 0 ? [] : [cutOff.length === 1 ? `The list for ${cutOff[0]!.sha} names no matching path, but may be cut off.` : `The lists for ${list(cutOff.map((h) => h.sha))} name no matching path, but may be cut off.`]),
              ].join(' '),
              support: [ref(governanceAt), ...lists.filter((c) => heads.some((h) => h.sha === c.revision)).map(ref)],
            };
      return { id, version, applies, matched: [], withdrawn };
    });
    return { policies, governance: governanceAt };
  };

  /** Question 2's facts for one obligation in the state: its authority, how it came to apply, and every authorization of it. */
  const obligationFacts = (o: TypedEntry<'obligation'>, cut: Cut): RequiredFacts['obligations'][number] => {
    const authority = cut.dimensions.get(o.id)?.authority ?? { value: 'unknown' as const, support: [] };
    const cited = authority.support.map((r) => entries[r.seq]).filter((e) => e !== undefined) as TypedEntry[];
    const auth = cited.find((e): e is TypedEntry<'authorization'> => e.kind === 'authorization');
    const earlier = o.parent === null ? earlierVersions(o) : [];
    const match = o.match === null ? undefined : (entries[o.match.ref.seq] as TypedEntry<'policy-match'> | undefined);
    const chain = new Set([o.id, ...earlier.map((v) => v.id)]);
    const authorizations = of('authorization')
      .filter((a) => chain.has(a.obligation))
      .map((a) => {
        const unmet = unmetBy(a, o.id, cut);
        const independence = independenceOf(participantsBefore(cut.seq), a.actor, 'authorizer');
        return {
          id: a.id,
          ref: ref(a),
          actor: a.actor,
          via: a.via,
          obligation: a.obligation,
          unmet,
          why: unmet.length === 0 ? 'It meets every condition.' : `It doesn't count: ${list(unmet.map((c) => conditionText(c, a, o.id, cut)))}.`,
          independence: { value: independence.value, why: independence.why, support: independence.support },
          runBy: declaredRunBy(a),
        };
      });
    const value = authority.value;
    const fact: Fact<Exclude<typeof value, 'unknown'>> =
      value === 'unknown'
        ? {
            value,
            why: !cut.dimensions.has(o.id)
              ? (cut.unassessed ?? 'No assessment records its authority.')
              : authorizations.length === 0
                ? "No authorization of it is in the ledger. A linked ticket doesn't establish authority by itself."
                : cut.at === 'merge'
                  ? "No authorization in the ledger meets ADR 0006's conditions at merge: recorded before the merge and not retracted before it, a governed rule, this version's content hash, an authorizer whose human fact is yes, who holds the rule's role, and who isn't the PR author or an established prompter, and through the operator route, a declaration that a person ran the command. Each is listed with what it didn't meet."
                  : "No authorization in the ledger meets ADR 0006's conditions: not retracted, a governed rule, this version's content hash, an authorizer whose human fact is yes, who holds the rule's role, and who isn't the PR author or an established prompter, and through the operator route, a declaration that a person ran the command. Each is listed with what it didn't meet.",
            support: authority.support,
          }
        : {
            value,
            why:
              value === 'approved-policy' && match !== undefined
                ? `From policy ${match.policy.id}, version ${match.policy.version}, in the governed inputs, whose selector matched ${match.paths.join(', ')} in what ${match.revision} changes. Policies are approved with the governed inputs, so no authorization is needed.`
                : auth === undefined
                  ? `Recorded as ${value}.`
                  : `Authorized by ${auth.actor} via ${auth.via}, a governed rule, for this version's content hash.`,
            support: authority.support,
          };
    const link = o.link === null ? undefined : (entries[o.link.ref.seq] as TypedEntry<'link'> | undefined);
    const parent = o.parent === null ? undefined : obligationById.get(o.parent.id);
    const parentLink = parent?.link == null ? undefined : (entries[parent.link.ref.seq] as TypedEntry<'link'> | undefined);
    return {
      id: o.id,
      ref: ref(o),
      source: o.source,
      authority: fact,
      authorizer: value === 'unknown' ? null : (auth?.actor ?? null),
      linked: linkFacts(link),
      supersedes: earlier.map((v) => ({ id: v.id, ref: ref(v), contentHash: v.source.contentHash })),
      policy: match === undefined ? null : { id: match.policy.id, version: match.policy.version, match: itemRef(match) },
      partOf: parent === undefined ? null : { id: parent.id, ref: ref(parent), source: parent.source, linked: linkFacts(parentLink) },
      splitBy: o.splitBy === null ? null : { actor: o.splitBy, actorFacts: actFacts(o.splitBy, o), runBy: declaredRunBy(o) },
      authorizations,
    };
  };

  // --- 3. Evidence ---
  /** Every version of a criterion, or a part alone: claims and evidence links naming any of them count (ADR 0006, Versions). */
  const chainOf = (o: TypedEntry<'obligation'>): string[] => {
    if (o.parent !== null) return [o.id];
    const root = (x: TypedEntry<'obligation'>): string => (x.supersedes === null ? x.id : root(obligationById.get(x.supersedes.id)!));
    return of('obligation').filter((x) => x.parent === null && root(x) === root(o)).map((x) => x.id);
  };
  /** Each offered item's own values at the snapshot's commit, from the items it holds; the set as its recorded support cites it. */
  const offeredIn = (s: EvidenceSnapshot, o: EvidenceSnapshot['obligations'][number]) => {
    const inScope = s.existed.map((i) => entries[i.ref.seq]!).filter(isSnapshotItem);
    const set = new Set(o.dimensions.basis.support.map((r) => r.seq));
    return offeredEvidence(chainOf(obligationById.get(o.obligation.id)!), inScope, s.revision).map(({ evidence: e, through, own, current }) => ({
      id: e.id,
      ref: ref(e),
      outcome: e.outcome,
      through: through.map((t) => ({ link: t.link.id, linkRef: ref(t.link), attempt: t.attempt.id })),
      ...own,
      trustRule: own.basis === 'approved-trusted-check-result' ? e.trustRule!.id : null,
      notTrusted: own.basis === 'approved-trusted-check-result' ? null : notTrusted(e),
      current,
      inSet: set.has(e.seq),
    }));
  };
  /** ADR 0007, Evidence basis and trusted checks: the conditions an untrusted item's own entry misses, as for authorizations and judgments. */
  const notTrusted = (e: TypedEntry<'evidence'>) => {
    const unmet = unmetTrustConditions(e);
    const rule = e.trustRule;
    const reason = (c: TrustCondition): string => {
      switch (c) {
        case 'no-rule':
          return `no trust rule in force when it was recorded names both its app, ${e.producer.name}, and its check, "${e.name}"`;
        case 'producer-not-platform':
          return e.producer.identifiedBy === 'uploader' ? `the uploader names its producer, ${e.producer.name}; the platform doesn't identify it` : "who produced it is unknown; the platform doesn't identify it";
        case 'other-app':
          return `its producer is ${e.producer.name}, not the rule's app, ${rule!.app}`;
        case 'not-check-run':
          return `it is ${e.evidenceKind === 'artifact' ? 'an artifact' : 'a commit status'}, not a check run`;
        case 'other-check':
          return `its check is "${e.name}", not the rule's, "${rule!.check}"`;
        case 'repo-workflow':
          return 'it ran on a repo workflow, which the change under review can edit, so it is never trusted, whatever a rule says';
      }
    };
    return { unmet, why: `${rule === null ? "It isn't trusted" : `It records trust rule ${rule.id}, but isn't trusted under it`}: ${list(unmet.map(reason))}.` };
  };
  /**
   * ADR 0007, Sufficiency: each judgment a snapshot holds of any version of the criterion, checked at its commit with
   * the actor facts and participants recorded before `cutoff`, the approval's or the merge's position, as the writer did.
   */
  const judgmentsIn = (s: EvidenceSnapshot, o: EvidenceSnapshot['obligations'][number], cutoff: number): JudgmentFacts[] => {
    const obligation = obligationById.get(o.obligation.id)!;
    const revision = of('revision').find((r) => r.sha === s.revision);
    if (revision === undefined) return [];
    const inScope = s.existed.map((i) => entries[i.ref.seq]!).filter(isSnapshotItem);
    const participantsAt = participantsBefore(cutoff);
    const setting = o.dimensions.sufficiency.support[0]?.seq;
    const checks = judgmentsOf({ obligation, chain: chainOf(obligation), items: inScope, actorAt: actorBefore, participants: participantsAt, cutoff, revision, match: null });
    return checks.map(({ judgment: j, judge, independence, unmet }) => {
      const reason = (c: SufficiencyCondition): string => {
        switch (c) {
          case 'other-version':
            return `it judged ${j.obligation}, another version of the text, not ${obligation.id}`;
          case 'other-commit':
            return `it judged ${j.revision}, not the commit assessed, ${s.revision}`;
          case 'retracted': {
            const by = inScope.find((e): e is TypedEntry<'correction'> => e.kind === 'correction' && e.corrects.id === j.id)!;
            return `${by.actor} retracted it (${by.id}): "${by.reason}"`;
          }
          case 'no-rule':
            return j.rule === null ? `no governed sufficiency rule in force when it was recorded admitted ${j.actor}` : `${j.actor} didn't hold the role ${j.rule.role ?? ''} that rule ${j.rule.id} needs`;
          case 'judge-not-human':
            return `${j.actor}'s human fact was ${judge?.human.value ?? 'unknown'} when it was recorded, not yes`;
          case 'judge-not-independent':
            return `${j.actor} isn't independent of the change (${lowerFirst(independence.why.replace(/\.$/, ''))})`;
          case 'names-no-offered-evidence':
            return j.evidence.length === 0 ? 'it names no evidence' : `none of the evidence it names (${list(j.evidence.map((e) => e.id))}) is offered for the criterion here`;
          case 'not-whole-criterion':
            return "it doesn't state that the evidence covers the whole criterion, so it can't resolve it; a person splits the criterion or records needs-review instead";
          case 'run-by-not-person':
            return notDeclaredPerson(j);
        }
      };
      const counts = unmet.length === 0;
      const sets = counts && setting === j.seq;
      return {
        id: j.id,
        ref: ref(j),
        actor: j.actor,
        value: j.value,
        obligation: j.obligation,
        revision: j.revision,
        scope: j.scope,
        reason: j.reason,
        rule: j.rule?.id ?? null,
        evidence: j.evidence.map((e) => e.id),
        coversWholeCriterion: j.coversWholeCriterion,
        independence: j.value === 'human-confirmed-in-scope' ? { value: independence.value, why: independence.why, support: independence.support } : null,
        runBy: declaredRunBy(j),
        ...(j.attestation !== undefined ? { attestation: j.attestation } : {}),
        counts,
        sets,
        unmet,
        why: !counts ? `It doesn't count: ${list(unmet.map(reason))}.` : sets ? 'It counts. As the latest that counts, it sets the sufficiency.' : 'It counts, but a later judgment that counts replaces it.',
      };
    });
  };
  const reportSnapshot = (s: EvidenceSnapshot, cutoff: number): Snapshot => ({
    existed: s.existed,
    timingUnknown: s.timingUnknown,
    obligations: s.obligations.map((o) => ({ ...state(o.obligation.id, o.dimensions), evidence: offeredIn(s, o), judgments: judgmentsIn(s, o, cutoff) })),
  });
  /** Every piece of evidence, with every link offering it for an obligation, its own or another attempt's, and any retraction (ADR 0006). */
  const evidenceFacts = (): EvidenceAtApprovalFacts['evidence'] =>
    of('evidence').map((e) => ({
      id: e.id,
      ref: ref(e),
      name: e.name,
      outcome: e.outcome,
      asserts: e.asserts,
      run: e.run,
      ranOn: e.ranOn,
      ciConfigEdit: ciConfigEditOf(e, of('changed-paths')),
      poster: posterOf(e),
      retracted: retraction(e.id),
      links: of('link').flatMap((l) =>
        l.subject.kind === 'evidence' && (l.subject.evidence.id === e.id || isAttemptOf(l.subject.evidence.id, e))
          ? [{
              id: l.id,
              ref: ref(l),
              obligation: l.subject.obligation.id,
              via: l.via,
              actor: l.actor,
              runBy: declaredRunBy(l),
              at: l.at,
              retracted: retraction(l.id),
              splitInto: of('obligation').filter((o) => o.parent?.id === (l.subject.kind === 'evidence' ? l.subject.obligation.id : '')).map((o) => o.id),
              attempt: l.subject.kind === 'evidence' && l.subject.evidence.id !== e.id ? l.subject.evidence.id : null,
            }]
          : [],
      ),
    }));
  const claimsWithoutObligation = (): EvidenceAtApprovalFacts['claimsWithoutObligation'] =>
    of('claim').flatMap((c) => (c.obligation === null ? [{ id: c.id, ref: ref(c), actor: c.actor, value: c.value, where: c.where, at: c.at }] : []));

  // --- 4. Approvals ---
  const author = participants.find((p) => p.role === 'author' && p.knownBy === 'platform');
  const prompters = establishedPrompters(participants);
  const producerClaims = participants.filter((p) => p.knownBy === 'producer-claim');
  const prompterRefs = prompters.length === 0 ? producerClaims.map(ref) : prompters.map(ref);
  const prompterSources = [...new Set(prompters.map((p) => p.source))];
  /** Question 4's author, prompters, and producer-reported participant claims. */
  const whoFacts: Omit<ApprovalsFacts, 'approvals'> = {
    author: author?.actor ?? null,
    prompters: {
      established: prompters.map((p) => ({ participant: p.id, actor: p.actor, ref: ref(p) })),
      why:
        prompters.length > 0
          ? `Named by ${list(prompterSources)}, ${prompterSources.length === 1 ? 'a governed source' : 'governed sources'}.`
          : producerClaims.length === 0
            ? 'No governed source names a prompter.'
            : // R7: the claims are listed with question 4's participant claims, so they aren't named here as well.
              `No governed source names a prompter. ${producerClaims.length === 1 ? 'The producer-reported participant claim is recorded but never establishes one.' : `The ${producerClaims.length} producer-reported participant claims are recorded but never establish one.`}`,
      support: prompterRefs,
    },
    participantClaims: producerClaims.map((p) => ({ id: p.id, role: p.role, detail: p.detail, ref: ref(p) })),
  };
  const fact = (reviewer: string | null, approval: { readonly seq: number }, which: 'human' | 'ai'): Fact<'yes' | 'no'> => {
    if (reviewer === null) return { value: 'unknown', why: 'The platform reports no account for the reviewer, so nothing about it is known.', support: [] };
    const actor = actorBefore(reviewer, approval.seq);
    if (actor === undefined) return { value: 'unknown', why: `No readable actor entry records ${reviewer}.`, support: [] };
    const f: ActorFact = actor[which];
    return { value: f.value, why: f.why, support: [ref(actor)] };
  };
  /** The approver's facts as recorded last, when a governance change altered them after the approval (ADR 0006). */
  const laterFacts = (a: ApprovalEntry): { human: Fact<'yes' | 'no'>; ai: Fact<'yes' | 'no'> } | null => {
    if (a.reviewer === null) return null;
    const before = actorBefore(a.reviewer, a.seq);
    const latest = of('actor').filter((x) => x.id === a.reviewer).at(-1);
    if (latest === undefined || before === undefined || latest.seq < a.seq) return null;
    if (latest.human.value === before.human.value && latest.ai.value === before.ai.value) return null;
    const later = (f: ActorFact): Fact<'yes' | 'no'> => ({ value: f.value, why: f.why, support: [ref(latest), latest.governance] });
    return { human: later(latest.human), ai: later(latest.ai) };
  };
  /**
   * ADR 0005, 2026-10-19 amendment: the platform can name a later head than the reviewer saw, so the named commit is
   * established only by evidence whose run names it, recorded on the approval's own clock strictly before it. Nothing
   * else establishes it: a commit's dates are the producer's, another review's commit can move the same way, and a
   * collection's head is on Pilotbook's clock. A retraction doesn't undo it: it says what counts for an obligation,
   * not what the platform recorded.
   */
  const commitPresenceOf = (a: ApprovalEntry): CommitPresence => {
    const on = of('evidence').filter((e) => e.run.source !== 'none' && e.run.sha === a.commit);
    const clock = a.at.basis === 'platform-recorded' ? a.at.clock : null;
    const clockName = clock === 'github' ? "GitHub's clock" : "Jira's clock";
    const earlier = on
      .filter((e) => clock !== null && e.at.basis === 'platform-recorded' && e.at.clock === clock && timing(e.at, a.at) === 'existed')
      .sort((x, y) => utcSeconds((x.at as { time: string }).time)! - utcSeconds((y.at as { time: string }).time)! || x.seq - y.seq);
    const first = earlier[0];
    if (first !== undefined) {
      const others = earlier.length - 1;
      return {
        established: true,
        by: { id: first.id, ref: ref(first), at: first.at },
        others,
        why: `${first.id}, evidence on this commit, is recorded at ${(first.at as { time: string }).time} on ${clockName}, before the approval${others === 0 ? '' : `, and so ${others === 1 ? 'is 1 more item' : `are ${others} more items`}`}. That shows GitHub had the commit then, not that it was the PR's head.`,
        support: [ref(first)],
      };
    }
    const unplaced = 'so nothing establishes that GitHub had it when the approval was given. GitHub can name a later head than the reviewer saw (ADR 0005).';
    const why =
      clock === null
        ? `The approval's time isn't platform-recorded, so no evidence on this commit can be placed before it, ${unplaced}`
        : on.length === 0
          ? `No evidence on this commit is recorded, ${unplaced}`
          : // Several are counted, and cited by the entries this fact rests on (ADR 0014, 2026-10-19 amendment, counts).
            `${on.length === 1 ? `One piece of evidence, ${on[0]!.id}, is` : `${on.length} pieces of evidence are`} recorded on this commit, but none on ${clockName} before the approval, ${unplaced}`;
    return { established: false, by: null, others: 0, why, support: on.length === 0 ? [ref(a)] : on.map(ref) };
  };
  /**
   * One approval's reviewer and facts, with the independence recorded with the approval: the flags and the facts at the
   * head use it, so a participant recorded later never raises or clears one (ADR 0006, ADR 0008). The independence from
   * every participant in the ledger is shown beside it when it differs. Whether it stands is the report's to add.
   */
  const approverFacts = (a: ApprovalEntry) => {
    const now = independenceOf(participants, a.reviewer);
    // The writer always records it with an approval; one recorded without it is never read as better than unknown.
    const recorded = a.independence ?? { value: 'unknown', why: 'No independence is recorded with the approval.', support: [] };
    return {
      review: a.id,
      ref: ref(a),
      actor: a.reviewer,
      revision: a.commit,
      at: a.at,
      commitPresence: commitPresenceOf(a),
      human: fact(a.reviewer, a, 'human'),
      ai: fact(a.reviewer, a, 'ai'),
      independence: { value: recorded.value, why: recorded.why, support: recorded.support },
      laterFacts: laterFacts(a),
      laterIndependence: now.value === recorded.value ? null : { value: now.value, why: now.why, support: now.support },
    };
  };
  /**
   * ADR 0011: who made an act the reports state rather than gate (a retraction, a risk acceptance, a split), with
   * their facts as recorded before it and their independence computed as for an approver: from the participants
   * recorded before the act, so one recorded later never changes what the act states (ADR 0006). The independence
   * from every participant in the ledger is shown beside it when it differs.
   */
  const actFacts = (actor: string, act: { readonly seq: number }): ActorFacts => {
    const before = independenceOf(participantsBefore(act.seq), actor, 'actor');
    const now = independenceOf(participants, actor, 'actor');
    return {
      human: fact(actor, act, 'human'),
      ai: fact(actor, act, 'ai'),
      independence: { value: before.value, why: before.why, support: before.support },
      laterIndependence: now.value === before.value ? null : { value: now.value, why: now.why, support: now.support },
    };
  };
  /** Question 4's provenance before the approvals' own: the author and the prompters, or the producer claims. */
  const whoRefs = [...(author === undefined ? [] : [ref(author)]), ...prompterRefs];
  /** An approval's entry and its approver's actor entry. */
  const approvalRefs = (a: ApprovalEntry) => {
    const actor = a.reviewer === null ? undefined : actorBefore(a.reviewer, a.seq);
    return [ref(a), ...(actor === undefined ? [] : [ref(actor)])];
  };

  // --- 5. What is unresolved ---
  /** Each split criterion and its parts (ADR 0006, Compound criteria): resolved only when every part is. */
  const splitsAt = (obligations: readonly TypedEntry<'obligation'>[], cut: Cut): UnresolvedFacts['splits'] =>
    [...new Set(obligations.flatMap((o) => (o.parent === null ? [] : [o.parent.id])))].map((parent) => {
      const parts = obligations.filter((o) => o.parent?.id === parent);
      const isResolved = (o: TypedEntry<'obligation'>) => unresolvedDimensions(flat(cut.dimensions.get(o.id)!)).length === 0;
      const resolved = parts.filter(isResolved).map((o) => o.id);
      const unresolvedParts = parts.filter((o) => !isResolved(o)).map((o) => o.id);
      return {
        parent,
        ref: ref(obligationById.get(parent)!),
        parts: parts.map((o) => o.id),
        resolved,
        unresolved: unresolvedParts,
        partiallyAddressed: resolved.length > 0 && unresolvedParts.length > 0,
      };
    });
  const riskAcceptanceOf = (r: TypedEntry<'risk-accepted'>): RiskAcceptance => ({
    id: r.id,
    actor: r.actor,
    actorFacts: actFacts(r.actor, r),
    runBy: declaredRunBy(r),
    scope: r.scope,
    reason: r.reason,
    ref: ref(r),
    ...(r.attestation !== undefined ? { attestation: r.attestation } : {}),
  });
  /**
   * Who accepted an obligation's risk in the state: every acceptance it holds that it doesn't hold a retraction of, in
   * recording order. A later acceptance doesn't replace an earlier one: each stands (ADR 0010, 2026-10-20 amendment).
   */
  const riskAcceptedAt = (obligation: string, cut: Cut): RiskAcceptance[] =>
    of('risk-accepted').filter((r) => r.obligation === obligation && cut.existed.has(r.id) && retractedIn(cut, r.id) === null).map(riskAcceptanceOf);
  /** Each acceptance of an obligation's risk that the state holds a retraction of (#107). */
  const riskRetractedAt = (obligation: string, cut: Cut): RetractedRiskAcceptance[] =>
    of('risk-accepted').flatMap((r) => {
      const by = r.obligation === obligation && cut.existed.has(r.id) ? retractedIn(cut, r.id) : null;
      return by === null ? [] : [{ ...riskAcceptanceOf(r), retractedBy: by }];
    });

  // --- Sources the latest run couldn't read (ADR 0009) ---
  // The latest collection entry states the gaps now: a run writes one whenever its gaps differ from the last.
  const latestRun = of('collection').at(-1);
  const gapList: readonly GapFacts[] = latestRun === undefined ? [] : latestRun.unreached.map((u) => ({ ...u, run: latestRun.run.id, ref: ref(latestRun) }));
  /** For each of a report's questions, the gaps that can leave it incomplete, and its answers with a none that a gap makes unknown. */
  const gapsBy = <Q extends string>(keys: readonly Q[], affects: { readonly [K in Affects['kind']]: readonly Q[] }) => {
    const gaps = {} as Record<Q, readonly GapFacts[]>;
    for (const q of keys) gaps[q] = gapList.filter((g) => affects[g.affects.kind].includes(q));
    /** An answer that would read none reads unknown while a gap can hide what it would hold. */
    const unlessGaps = <F>(q: Q, a: Answer<F>): Answer<F> => {
      const these = gaps[q];
      if (a.status !== 'none' || these.length === 0) return a;
      return {
        status: 'unknown',
        reason: `${a.reason} But run ${these[0]!.run} couldn't read ${list(these.map((g) => g.request))}, so what ${these.length === 1 ? 'it holds' : 'they hold'} may be missing here.`,
        provenance: [...a.provenance, these[0]!.ref],
      };
    };
    return { gaps, unlessGaps };
  };

  // --- Notices ---
  const notices = (): Notice[] => {
    const governance = of('governance');
    // ADR 0011: the first entry each operator action recorded, so a reader can find them.
    const actions = new Map<string, TypedEntry>();
    for (const e of entries) if ('foundIn' in e && e.foundIn.step === 'operator' && !actions.has(e.foundIn.id)) actions.set(e.foundIn.id, e);
    // ADR 0011, 2026-10-20 amendment: the actions recorded before the declaration existed, whose acts read unknown.
    const undeclared = [...new Set(entries.flatMap((e) => (declaredRunBy(e as never) === 'unknown' ? [(e as { foundIn: { id: string } }).foundIn.id] : [])))];
    const out: Notice[] = [
      {
        id: 'not-audit-grade',
        support: [...actions.values()].map(ref),
        why: [
          "Shadow mode: the operator controls the ledger's storage and Fieldstation's clock (every pilotbook-recorded time), and no ledger head hash is anchored outside the operator's reach (ADR 0003). The chain shows edits by others and accidental damage, but not a truncated tail or a rewrite by the operator.",
          ...(actions.size === 0
            ? []
            : [
                `Operator actions (${list([...actions.keys()])}) are attributed to the account behind the token that recorded them. That is who held the token, as far as Fieldstation can tell, not which person ran the command (ADR 0011).`,
                `Whether a person or an agent ran each act is the operator's declaration, which Fieldstation doesn't establish (ADR 0011, 2026-10-20 amendment).${
                  undeclared.length === 0 ? '' : ` ${list(undeclared)} ${undeclared.length === 1 ? 'was' : 'were'} recorded before Fieldstation asked for one, so whether a person ran ${undeclared.length === 1 ? 'it' : 'them'} is unknown.`
                }`,
              ]),
        ].join(' '),
      },
    ];
    const supplied = governance.filter((g) => g.approval === 'operator-supplied');
    if (supplied.length > 0) {
      out.push({
        id: 'governed-inputs-operator-supplied',
        why: `The operator supplied the governed inputs: the roster, the lists of AI and automation apps, the prompter sources, the authorization, sufficiency, and trust rules, and the CI-config paths. Who approved them isn't recorded (ADR 0006). Versions in force: ${list(supplied.map((g) => `${g.version}${g.step === null ? ' (when the ledger opened)' : ` (from governance change ${g.step})`}`))}.`,
        support: supplied.map(ref),
      });
    }
    // ADR 0007: a trusted check result rests on the tenant's statement that the repository can't instruct the runner.
    const trusted = of('evidence').filter(meetsRecordedRule);
    if (trusted.length > 0) {
      const rules = trusted.map((e) => e.trustRule!).filter((r, i, all) => all.findIndex((x) => canonicalize(x) === canonicalize(r)) === i);
      out.push({
        id: 'trust-rules-tenant-statement',
        why: `Evidence here is an approved trusted check result under ${rules.length === 1 ? 'a trust rule' : 'trust rules'} the tenant governs: ${rules
          .map((r) => `${r.id} (app ${r.app}, check ${r.check}), stating "${r.statement.replace(/\s*\n\s*/g, ' ')}"`)
          .join('; ')}. That the repository under review can't instruct ${rules.length === 1 ? 'the runner' : 'these runners'} is the tenant's statement. Fieldstation can't verify it (ADR 0007). A trusted result proves only what it asserts, not the criterion.`,
        support: trusted.map(ref),
      });
    }
    // ADR 0007, 2026-10-15 amendment: a CI-config entry is the tenant's statement that the repository configures that CI.
    const covered = of('evidence').filter((e) => e.ciConfig.some((c) => coversRun(c, e.run)));
    if (covered.length > 0) {
      const used = covered.flatMap((e) => e.ciConfig.filter((c) => coversRun(c, e.run))).filter((c, i, all) => all.findIndex((x) => canonicalize(x) === canonicalize(c)) === i);
      out.push({
        id: 'ci-config-tenant-statement',
        why: `Question 3's CI-config statements read ${used.length === 1 ? 'a CI-config entry' : 'CI-config entries'} the tenant governs: ${used
          .map((c) => `${c.id} (${c.covers.source === 'actions' ? 'GitHub Actions runs' : `statuses whose context starts with "${c.covers.contextPrefix}"`}, paths ${c.paths.join(', ')})`)
          .join('; ')}. That the repository configures that CI in those paths is the tenant's statement. Fieldstation can't verify it, and a path no entry names isn't read as CI config (ADR 0007).`,
        support: covered.map(ref),
      });
    }
    if (latestRun !== undefined && gapList.length > 0) {
      out.push({
        id: 'unreached-sources',
        why: `The latest run that recorded what it couldn't read, ${latestRun.run.id}, needed ${gapList.length === 1 ? 'a source' : `${gapList.length} sources`} for this PR and couldn't read ${gapList.length === 1 ? 'it' : 'them'}: ${gapList
          .map((g) => `${g.request} (${g.result}${g.status === null ? ', no response' : `, HTTP ${g.status}`})`)
          .join('; ')}. Each answer ${gapList.length === 1 ? 'it' : 'they'} can leave incomplete lists ${gapList.length === 1 ? 'it' : 'them'}, and one that would read none reads unknown. A later run that reads ${gapList.length === 1 ? 'it' : 'them'} records what it finds (ADR 0009).`,
        support: [ref(latestRun)],
      });
    }
    if (errors.length > 0) {
      out.push({
        id: 'ledger-errors',
        support: [],
        why: `Reading the ledger reported ${errors.length} error${errors.length === 1 ? '' : 's'}: ${errors.map((e) => `line ${e.line}: ${e.kind} (${e.message})`).join('; ')}. The answers below are computed from the ${entries.length} entries that checked out. References to entries that didn't are kept as recorded.`,
      });
    }
    return out;
  };

  return {
    entries,
    errors,
    of,
    actorBefore,
    participantsBefore,
    reviews,
    approvals,
    items,
    corrections,
    retractedBy,
    retractionOf,
    retraction,
    retractedIn,
    obligationById,
    withdrawalsOf,
    revised,
    revisions,
    linkGap,
    policiesAt,
    obligationFacts,
    reportSnapshot,
    judgmentsIn,
    evidenceFacts,
    claimsWithoutObligation,
    whoFacts,
    whoRefs,
    approverFacts,
    approvalRefs,
    actFacts,
    splitsAt,
    riskAcceptedAt,
    riskRetractedAt,
    latestRun,
    gapsBy,
    notices,
  };
}

export function isSnapshotItem(e: TypedEntry): e is SnapshotItemEntry {
  return (
    e.kind === 'authorization' || e.kind === 'claim' || e.kind === 'evidence' || e.kind === 'link' || e.kind === 'sufficiency' || e.kind === 'risk-accepted' || e.kind === 'correction'
  );
}

export function flat(d: SupportedDimensions): EvidenceDimensions {
  return {
    authority: d.authority.value,
    claim: d.claim.value,
    basis: d.basis.value,
    provenance: d.provenance.value,
    revision: d.revision.value,
    sufficiency: d.sufficiency.value,
  };
}

export function state(obligation: string, d: SupportedDimensions): ObligationState {
  const dimensions = flat(d);
  return { obligation, dimensions, label: summaryLabel(dimensions) };
}

/** Each check with more than one attempt, its attempts in source-time order (ADR 0007, 2026-10-15 amendment, reruns). */
/** Stated in every report's question 2, and in the brief's *Required*: the author chooses which tickets to link (ADR 0006). */
export const linkGapSentence = 'Whoever opens or edits the PR chooses which tickets to link. A requirement nobody linked isn\'t in this record.';

export function checksOf(evidence: readonly TypedEntry<'evidence'>[]): { name: string; run: TypedEntry<'evidence'>['run']; attempts: string[] }[] {
  const groups = new Map<string, TypedEntry<'evidence'>[]>();
  for (const e of evidence) {
    const key = attemptKeyOf(e);
    if (key !== null) groups.set(key, [...(groups.get(key) ?? []), e]);
  }
  const seconds = (e: TypedEntry<'evidence'>) => (e.at.basis === 'unknown' ? null : utcSeconds(e.at.time));
  const bySourceTime = (a: TypedEntry<'evidence'>, b: TypedEntry<'evidence'>) => {
    const x = seconds(a);
    const y = seconds(b);
    if (x !== null && y !== null && x !== y) return x - y;
    if ((x === null) !== (y === null)) return x === null ? 1 : -1;
    return a.seq - b.seq;
  };
  return [...groups.values()].filter((g) => g.length > 1).map((g) => ({ name: g[0]!.name, run: g[0]!.run, attempts: [...g].sort(bySourceTime).map((e) => e.id) }));
}
