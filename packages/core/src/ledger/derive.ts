import { isCiVerifiedAttestationForCommit } from '../attestation/signature.ts';
import type { Claim, EvidenceBasis, Provenance, RevisionApplicability } from '../evidence/dimensions.ts';
import { sameCheck } from './attempts.ts';
import type { Independence, Ref, SupportedDimensions, TypedEntry } from './entries.ts';
import { independenceOf } from './independence.ts';
import { revisionOf } from './ran-on.ts';
import { declaredRunBy } from './run-by.ts';
import { meetsRecordedRule } from './trust.ts';

// How one obligation's six dimension values are derived from ledger entries.
// Authority follows ADR 0006; the other five follow ADR 0007. Every case the
// rules don't cover gives the least confident value, never a default that looks
// complete. Deterministic code only: no model output is read here.

/** The items a snapshot is made of (ADR 0003, Time; links added by ADR 0006). */
export type SnapshotItemEntry = TypedEntry<'authorization' | 'claim' | 'evidence' | 'link' | 'sufficiency' | 'risk-accepted' | 'correction'>;

/** The entries a derivation may read. */
export type DerivationView = {
  /** The obligation version assessed. */
  readonly obligation: TypedEntry<'obligation'>;
  /** Every version of its criterion: claims and evidence links name any of them (ADR 0006, Versions). */
  readonly chain: readonly string[];
  /** The claims, evidence, links, and human judgments in scope: a snapshot's existing items, or everything recorded. */
  readonly items: readonly SnapshotItemEntry[];
  /** The latest entry recording an actor before a position, if any. */
  readonly actorAt: (id: string, before: number) => TypedEntry<'actor'> | undefined;
  /** The participants in scope, one entry each: the latest recorded before the cutoff. */
  readonly participants: readonly TypedEntry<'participant'>[];
  /**
   * Facts recorded from here on don't count: the approval's position for a snapshot,
   * so a roster corrected later never improves it (ADR 0006). Infinity for an assessment.
   */
  readonly cutoff: number;
  /** The revision entry for the assessed commit. */
  readonly revision: TypedEntry<'revision'>;
  /** For a policy's obligation version, the match that created it (ADR 0006, Policies); otherwise null. */
  readonly match: TypedEntry<'policy-match'> | null;
};

const ref = (e: { readonly seq: number; readonly hash: string }): Ref => ({ seq: e.seq, hash: e.hash });

export function deriveDimensions(view: DerivationView): SupportedDimensions {
  const { obligation, revision, cutoff } = view;
  const ob = obligation.id;
  const chain = new Set(view.chain);
  const sha = revision.sha;
  /** An actor's facts as recorded before an item was, and before the cutoff. */
  const actorFor = (id: string, item: { readonly seq: number }) => view.actorAt(id, Math.min(item.seq, cutoff));

  // A retraction in scope removes the item it retracts. One recorded later doesn't reach back.
  const items = live(view.items);
  const ofKind = <K extends SnapshotItemEntry['kind']>(kind: K) => items.filter((e): e is TypedEntry<K> => e.kind === kind);

  // Authority (ADR 0006, Authorization): a governed rule, this version's content hash, an
  // authorizer whose human fact is yes (with the rule's role), who isn't established as not independent,
  // and through the operator route, declared run by a person (ADR 0011, 2026-10-20 amendment).
  const authorized = ofKind('authorization')
    .filter((a) => a.obligation === ob)
    .flatMap((a) => {
      const actor = actorFor(a.actor, a);
      if (a.rule === null || !a.contentHashMatches || actor === undefined || actor.human.value !== 'yes') return [];
      if (a.rule.role !== null && !actor.roles.includes(a.rule.role)) return [];
      if (a.via === 'operator' && declaredRunBy(a) !== 'person') return [];
      const independence = independenceOf(view.participants, a.actor);
      return independence.value === 'not-independent' ? [] : [{ a, actor, independence }];
    })
    .at(-1);
  // A policy's obligation (ADR 0006, Policies): the governed policy, by its match, needs no authorization.
  const match = view.match;
  const authority: SupportedDimensions['authority'] =
    match !== null && match.policy.contentHash === obligation.source.contentHash
      ? { value: 'approved-policy', support: [ref(obligation), ref(match), match.governance, match.changedPaths.ref] }
      : authorized !== undefined
      ? {
          value: 'approved-requirement',
          support: [ref(obligation), ref(authorized.a), authorized.a.governance, ref(authorized.actor), ...authorized.independence.support],
        }
      : { value: 'unknown', support: [ref(obligation)] };

  // Which evidence counts (ADR 0007): each offered item has its own values; the current ones aren't established as on another commit.
  const offered = offeredEvidence(view.chain, view.items, sha);
  const current = offered.filter((o) => o.current);
  const cite = (os: readonly OfferedItem[]) => unique(os.flatMap((o) => [ref(o.evidence), ...o.links.map(ref), ...o.through.map((t) => ref(t.link))]));

  // Claim (ADR 0007, Claim): a check's outcome is a report, like a claim. Any failure wins; a cancelled or skipped run counts last.
  const claims = ofKind('claim').filter((e) => e.obligation !== null && chain.has(e.obligation));
  const reporting = (value: Claim, outcome: TypedEntry<'evidence'>['outcome'] | null): SupportedDimensions['claim'] | null => {
    const found = [...claims.filter((e) => e.value === value).map(ref), ...cite(current.filter((o) => o.evidence.outcome === outcome))];
    return found.length > 0 ? { value, support: found } : null;
  };
  const claim =
    reporting('reported-failure', 'failure') ??
    reporting('blocked-or-not-assessed', null) ??
    reporting('reported-pass', 'success') ??
    reporting('blocked-or-not-assessed', 'other') ?? { value: 'unaddressed', support: claims.map(ref) };
  const asserted = claims.filter((e) => e.value !== 'unaddressed');

  // Sufficiency (ADR 0007): the latest judgment that counts. A confirmation must meet every condition;
  // insufficient and needs-review lower confidence, so they count from any recorded actor.
  const counting = judgmentsOf(view, offered).filter((j) => j.unmet.length === 0 && j.judge !== undefined).at(-1);
  const sufficiency: SupportedDimensions['sufficiency'] =
    counting?.judge === undefined
      ? { value: 'unknown', support: [] }
      : counting.judgment.value === 'human-confirmed-in-scope'
        ? { value: counting.judgment.value, support: [ref(counting.judgment), ref(counting.judge), counting.judgment.governance, ...cite(counting.named), ...counting.independence.support] }
        : { value: counting.judgment.value, support: [ref(counting.judgment), ref(counting.judge)] };

  // Basis, provenance, and revision: one coherent set (ADR 0007). When a confirmation sets sufficiency, the set is
  // the evidence it names that is still offered; otherwise one item, the first by revision, provenance, basis, then recording order.
  const set = counting?.judgment.value === 'human-confirmed-in-scope' ? counting.named : [...offered].sort(byConfidence).slice(0, 1);
  const least = set.length > 0 ? leastConfident(set.map((o) => o.own)) : undefined;
  const basis: SupportedDimensions['basis'] =
    least !== undefined
      ? { value: least.basis, support: least.basis === 'approved-trusted-check-result' ? [...cite(set), ...unique(set.map((o) => o.evidence.governance))] : cite(set) }
      : asserted.length > 0
        ? { value: 'assertion-only', support: asserted.map(ref) }
        : { value: 'none', support: [] };
  const provenance: SupportedDimensions['provenance'] = least !== undefined ? { value: least.provenance, support: cite(set) } : { value: 'unknown', support: [] };
  const revisionValue: SupportedDimensions['revision'] = least !== undefined ? { value: least.revision, support: [ref(revision), ...cite(set)] } : { value: 'unknown', support: [] };

  return { authority, claim, basis, provenance, revision: revisionValue, sufficiency };
}

/** A claim's assessment: five of the six dimensions. No obligation gives a claim authority, so it has none (ADR 0016). */
export type ClaimDimensions = Omit<SupportedDimensions, 'authority'>;

/** What a claim's assessment reads: the claim, the items in scope, and the commit it is assessed at (the current head, or the head at merge). */
export type ClaimView = { readonly claim: TypedEntry<'claim'>; readonly items: readonly SnapshotItemEntry[]; readonly revision: TypedEntry<'revision'> };

/**
 * A claim's five dimensions (ADR 0016, The claim assessment, and its 2026-10-20 amendments). The evidence is what
 * its links resolved to when it was recorded, unless retracted in scope. The claim follows 0007's order over the
 * claim and that evidence's current items, so a failure wins. Basis, provenance, and revision are the one item 0007's
 * order picks first, or with none, `assertion-only` (`none` for a claim that is `unaddressed`) and `unknown`.
 * Sufficiency is `unknown`: no one judges a claim yet.
 */
export function deriveClaimDimensions(view: ClaimView): ClaimDimensions {
  const { claim, revision } = view;
  const items = live(view.items);
  const resolved = (claim.pointers?.evidence ?? []).flatMap((p) => items.filter((e): e is TypedEntry<'evidence'> => e.kind === 'evidence' && e.id === p.id));
  const offered = resolved.map((e): OfferedItem => ({ evidence: e, links: [], through: [], own: ownValues(e, revision.sha), current: true }));
  const anyCurrent = offered.some((o) => o.own.revision !== 'mismatch-established');
  const current = offered.filter((o) => !anyCurrent || o.own.revision !== 'mismatch-established');

  const reporting = (value: Claim, outcome: TypedEntry<'evidence'>['outcome'] | null): ClaimDimensions['claim'] | null => {
    const found = [...(claim.value === value ? [ref(claim)] : []), ...current.filter((o) => o.evidence.outcome === outcome).map((o) => ref(o.evidence))];
    return found.length > 0 ? { value, support: found } : null;
  };
  const claimValue =
    reporting('reported-failure', 'failure') ??
    reporting('blocked-or-not-assessed', null) ??
    reporting('reported-pass', 'success') ??
    reporting('blocked-or-not-assessed', 'other') ?? { value: 'unaddressed', support: [ref(claim)] };

  const [first] = [...offered].sort(byConfidence);
  if (first === undefined) {
    const asserted = claim.value !== 'unaddressed';
    return {
      claim: claimValue,
      basis: asserted ? { value: 'assertion-only', support: [ref(claim)] } : { value: 'none', support: [] },
      provenance: { value: 'unknown', support: [] },
      revision: { value: 'unknown', support: [] },
      sufficiency: { value: 'unknown', support: [] },
    };
  }
  const cite = [ref(first.evidence)];
  return {
    claim: claimValue,
    basis: { value: first.own.basis, support: first.own.basis === 'approved-trusted-check-result' ? [...cite, first.evidence.governance] : cite },
    provenance: { value: first.own.provenance, support: cite },
    revision: { value: first.own.revision, support: [ref(revision), ...cite] },
    sufficiency: { value: 'unknown', support: [] },
  };
}

/**
 * Why a sufficiency judgment doesn't count (ADR 0007, Sufficiency), in the order listed. Every judgment
 * must name this version and the assessed commit and not be retracted; a confirmation must also meet the rest,
 * the last of which is a declaration that a person ran the command (ADR 0011, 2026-10-20 amendment).
 */
export const sufficiencyConditions = [
  'other-version',
  'other-commit',
  'retracted',
  'no-rule',
  'judge-not-human',
  'judge-not-independent',
  'names-no-offered-evidence',
  'not-whole-criterion',
  'run-by-not-person',
] as const;
export type SufficiencyCondition = (typeof sufficiencyConditions)[number];

/** One sufficiency judgment of any version of the criterion, checked at the assessed commit. */
export type JudgmentCheck = {
  readonly judgment: TypedEntry<'sufficiency'>;
  /** The judge's facts as recorded before the judgment, and before the cutoff. */
  readonly judge: TypedEntry<'actor'> | undefined;
  readonly independence: Independence;
  /** The evidence it names that is offered for the criterion in scope. */
  readonly named: readonly OfferedItem[];
  readonly unmet: readonly SufficiencyCondition[];
};

/**
 * Every sufficiency judgment in scope of any version of the criterion, in recording order, with the
 * conditions it doesn't meet. Retracted judgments are listed too, so a reader sees why they don't count.
 */
export function judgmentsOf(view: DerivationView, offered: readonly OfferedItem[] = offeredEvidence(view.chain, view.items, view.revision.sha)): JudgmentCheck[] {
  const chain = new Set(view.chain);
  const retracted = new Set(view.items.flatMap((e) => (e.kind === 'correction' ? [e.corrects.id] : [])));
  return view.items.flatMap((j) => {
    if (j.kind !== 'sufficiency' || !chain.has(j.obligation)) return [];
    const judge = view.actorAt(j.actor, Math.min(j.seq, view.cutoff));
    const independence = independenceOf(view.participants, j.actor, 'judge');
    const named = offered.filter((o) => j.evidence.some((n) => n.id === o.evidence.id));
    const unmet: SufficiencyCondition[] = [];
    if (j.obligation !== view.obligation.id) unmet.push('other-version');
    if (j.revision !== view.revision.sha) unmet.push('other-commit');
    if (retracted.has(j.id)) unmet.push('retracted');
    if (j.value === 'human-confirmed-in-scope') {
      if (j.rule === null || (j.rule.role !== null && !(judge?.roles ?? []).includes(j.rule.role))) unmet.push('no-rule');
      if (judge?.human.value !== 'yes') unmet.push('judge-not-human');
      if (independence.value === 'not-independent') unmet.push('judge-not-independent');
      if (named.length === 0) unmet.push('names-no-offered-evidence');
      if (!j.coversWholeCriterion) unmet.push('not-whole-criterion');
      // ADR 0011, 2026-10-20 amendment: declared run by an agent, or with no declaration, it counts for nothing.
      if (declaredRunBy(j) !== 'person') unmet.push('run-by-not-person');
    }
    return [{ judgment: j, judge, independence, named, unmet }];
  });
}

/** The items in scope without those a correction in scope retracts. */
function live(items: readonly SnapshotItemEntry[]): SnapshotItemEntry[] {
  const retracted = new Set(items.flatMap((e) => (e.kind === 'correction' ? [e.corrects.id] : [])));
  return items.filter((e) => !retracted.has(e.id));
}

/** One offered item's own values at the assessed commit. Question 3 shows them next to the item (ADR 0007). */
export type OwnValues = { readonly basis: EvidenceBasis; readonly provenance: Provenance; readonly revision: RevisionApplicability };

/** A piece of evidence offered for the criterion, with the unretracted links offering it. */
export type OfferedItem = {
  readonly evidence: TypedEntry<'evidence'>;
  /** The links that name it. */
  readonly links: readonly TypedEntry<'link'>[];
  /** The links that name another attempt of its check, with that attempt (ADR 0007, 2026-10-15 amendment, reruns). */
  readonly through: readonly { readonly link: TypedEntry<'link'>; readonly attempt: TypedEntry<'evidence'> }[];
  readonly own: OwnValues;
  /** Not established as on another commit; or, when no offered item is, every one (ADR 0007, Which evidence counts). */
  readonly current: boolean;
};

/**
 * The evidence an unretracted link in scope offers for any version of the criterion (ADR 0006, Evidence links), in
 * recording order: the unretracted item it names, and every unretracted attempt of the same check in scope (ADR 0007,
 * 2026-10-15 amendment, reruns). A link still offers the other attempts when the one it names is retracted: which
 * attempt was linked doesn't decide what counts. `inScope` holds the corrections in scope; retracted items are dropped here.
 */
export function offeredEvidence(chain: readonly string[], inScope: readonly SnapshotItemEntry[], sha: string): OfferedItem[] {
  const versions = new Set(chain);
  const items = live(inScope);
  const links = items.filter((l): l is TypedEntry<'link'> => l.kind === 'link' && l.subject.kind === 'evidence' && versions.has(l.subject.obligation.id));
  const named = (l: TypedEntry<'link'>) => inScope.find((e): e is TypedEntry<'evidence'> => e.kind === 'evidence' && l.subject.kind === 'evidence' && e.id === l.subject.evidence.id);
  const offered = items.flatMap((e) => {
    if (e.kind !== 'evidence') return [];
    const linking = links.filter((l) => l.subject.kind === 'evidence' && l.subject.evidence.id === e.id);
    const through = links.flatMap((link) => {
      const attempt = named(link);
      return attempt !== undefined && attempt.id !== e.id && sameCheck(attempt, e) ? [{ link, attempt }] : [];
    });
    return linking.length === 0 && through.length === 0 ? [] : [{ evidence: e, links: linking, through, own: ownValues(e, sha) }];
  });
  const anyCurrent = offered.some((o) => o.own.revision !== 'mismatch-established');
  return offered.map((o) => ({ ...o, current: !anyCurrent || o.own.revision !== 'mismatch-established' }));
}

/**
 * True only when an evidence-bundle entry represents a known, served PR head on `sha`
 * AND carries a CI-verified `fieldstation-evidence/1` SSH attestation for `sha`.
 * Keeps `ownValues`, `supportProblems`, and `gradeEvidenceBundle` strictly aligned
 * with Hard Invariants #2 and #4.
 */
export function isCiVerifiedEvidenceBundle(e: TypedEntry<'evidence'>, sha: string): boolean {
  return (
    e.run.source === 'evidence-bundle' &&
    e.run.prHeadServed === true &&
    e.run.buildState === 'known' &&
    e.run.sha === sha &&
    isCiVerifiedAttestationForCommit(e.attestation, sha)
  );
}

/**
 * ADR 0007, Evidence basis: an approved trusted check result when the entry records a trust rule it meets,
 * rechecked from its own fields; otherwise offered evidence is an artifact with a claim.
 */
export function ownValues(e: TypedEntry<'evidence'>, sha: string): OwnValues {
  const provenance =
    e.producer.identifiedBy === 'platform' || isCiVerifiedEvidenceBundle(e, sha)
      ? 'established'
      : e.producer.identifiedBy === 'uploader'
        ? 'claimed'
        : 'unknown';
  return { basis: meetsRecordedRule(e) ? 'approved-trusted-check-result' : 'artifact-with-claim', provenance, revision: revisionOf(e.ranOn, sha) };
}

/** Refs without repeats, in first-seen order. */
function unique(refs: readonly Ref[]): Ref[] {
  return refs.filter((r, i) => refs.findIndex((x) => x.seq === r.seq) === i);
}

const revisionRank: Record<RevisionApplicability, number> = { 'match-established': 0, unknown: 1, 'mismatch-established': 2 };
const provenanceRank: Record<Provenance, number> = { established: 0, claimed: 1, unknown: 2 };
const basisRank: Record<EvidenceBasis, number> = { 'approved-trusted-check-result': 0, 'artifact-with-claim': 1, 'assertion-only': 2, none: 3 };

/**
 * The least confident value of each dimension across a set of items (ADR 0007, one coherent set). A mismatch ranks
 * below unknown: it is the stronger warning, `stale` under 0004's mapping. `own` must not be empty.
 */
export function leastConfident(own: readonly OwnValues[]): OwnValues {
  const worst = <T extends string>(xs: readonly T[], rank: Record<T, number>) => xs.reduce((a, b) => (rank[b] > rank[a] ? b : a));
  return { basis: worst(own.map((o) => o.basis), basisRank), provenance: worst(own.map((o) => o.provenance), provenanceRank), revision: worst(own.map((o) => o.revision), revisionRank) };
}

/** ADR 0007's order for the one item: revision, then provenance, then basis, then the earliest recorded. */
function byConfidence(a: OfferedItem, b: OfferedItem): number {
  return (
    revisionRank[a.own.revision] - revisionRank[b.own.revision] ||
    provenanceRank[a.own.provenance] - provenanceRank[b.own.provenance] ||
    basisRank[a.own.basis] - basisRank[b.own.basis] ||
    a.evidence.seq - b.evidence.seq
  );
}
