import type { LandedRelation, MergeMethod } from '../input/collected.ts';
import type { RanOn } from '../ledger/ran-on.ts';
import type {
  ActorFacts,
  AfterMergeItem,
  Answer,
  AuditorReport,
  DimensionName,
  EntryRef,
  EvidenceAtApprovalFacts,
  Fact,
  Flag,
  FlagId,
  GapFacts,
  JudgmentFacts,
  LaterRiskAcceptance,
  OfferedEvidence,
  RequiredFacts,
  RecordedRetraction,
  RiskAcceptance,
  Timing,
} from './auditor-report.ts';
import type { HandoffReport } from './handoff-report.ts';

// The summary at the top of each report (ADR 0014). It is computed from the report's own
// answers, never from the ledger, so it states nothing they don't. The always-shown facts
// come first, then every condition from a closed list in the list's fixed order: holding,
// with every item it concerns; not recorded; or unknown, where an unread source or an
// answer that states nothing it reads leaves it untold. The order is the list's, not a
// ranking, and nothing here says what to do.

export type QuestionNumber = 1 | 2 | 3 | 4 | 5;
export type ReportKind = 'auditor' | 'handoff';

/**
 * The closed list, in order (ADR 0014), with the reports each condition applies to and the questions it reads.
 * An unread source that reaches one of those questions, or an answer there that states nothing the condition reads,
 * makes a condition that doesn't hold `unknown`, and one that holds possibly incomplete.
 */
export const summaryConditions = [
  { id: 'unread-sources', reports: ['auditor', 'handoff'], questions: [] },
  { id: 'head', reports: ['handoff'], questions: [1] },
  { id: 'policy-unknown', reports: ['auditor', 'handoff'], questions: [2] },
  { id: 'no-approval', reports: ['auditor', 'handoff'], questions: [4] },
  { id: 'approval-other-revision', reports: ['auditor', 'handoff'], questions: [1, 4] },
  { id: 'approval-commit-not-established', reports: ['auditor', 'handoff'], questions: [4] },
  { id: 'approval-withdrawn', reports: ['auditor', 'handoff'], questions: [4] },
  { id: 'approver-fact-unknown', reports: ['auditor', 'handoff'], questions: [4] },
  { id: 'ai-approver', reports: ['auditor', 'handoff'], questions: [4] },
  { id: 'acts', reports: ['auditor', 'handoff'], questions: [2, 3, 5] },
  { id: 'failing-outcome', reports: ['auditor', 'handoff'], questions: [3] },
  { id: 'evidence-revision', reports: ['auditor', 'handoff'], questions: [3] },
  { id: 'ci-config-edit', reports: ['auditor', 'handoff'], questions: [3] },
  { id: 'status-by-author', reports: ['auditor', 'handoff'], questions: [3] },
  { id: 'after-merge', reports: ['auditor'], questions: [5] },
] as const satisfies readonly { readonly id: string; readonly reports: readonly ReportKind[]; readonly questions: readonly QuestionNumber[] }[];
export type SummaryConditionId = (typeof summaryConditions)[number]['id'];

/** The conditions a report's summary lists, in order. */
export function summaryConditionIds(kind: ReportKind): readonly SummaryConditionId[] {
  return summaryConditions.filter((c) => (c.reports as readonly ReportKind[]).includes(kind)).map((c) => c.id);
}

type Independence = Fact<'independent' | 'not-independent'>['value'];

/** One act by a person, as the answer it comes from states it (ADR 0011). `independence` is the actor's, as that answer states it, or null where it states none. */
export type SummaryAct =
  | { readonly kind: 'link'; readonly id: string; readonly item: string; readonly obligation: string | null; readonly question: QuestionNumber; readonly ref: EntryRef; readonly independence: null }
  | { readonly kind: 'split'; readonly id: string; readonly obligation: string; readonly parts: readonly string[]; readonly question: QuestionNumber; readonly ref: EntryRef; readonly independence: Independence }
  | { readonly kind: 'authorization'; readonly id: string; readonly obligation: string; readonly counts: boolean; readonly question: QuestionNumber; readonly ref: EntryRef; readonly independence: Independence }
  | {
      readonly kind: 'judgment';
      readonly id: string;
      readonly obligation: string;
      readonly value: JudgmentFacts['value'];
      readonly counts: boolean;
      readonly question: QuestionNumber;
      readonly ref: EntryRef;
      readonly independence: Independence | null;
    }
  | { readonly kind: 'risk-acceptance'; readonly id: string; readonly obligation: string; readonly timing: Timing | null; readonly question: QuestionNumber; readonly ref: EntryRef; readonly independence: Independence }
  | { readonly kind: 'retraction'; readonly id: string; readonly retracts: string; readonly timing: Timing | null; readonly question: QuestionNumber; readonly ref: EntryRef; readonly independence: Independence };

/** Each actor's acts, in the order the answers state them. */
export type SummaryActor = { readonly actor: string; readonly acts: readonly SummaryAct[] };

/** What each condition lists when it holds. */
export type SummaryItems = {
  readonly 'unread-sources': readonly { readonly run: string; readonly request: string; readonly questions: readonly QuestionNumber[]; readonly ref: EntryRef }[];
  /** The head is unknown (null), or its commit isn't recorded. */
  readonly head: readonly { readonly head: string | null }[];
  readonly 'policy-unknown': readonly { readonly policy: string; readonly version: string }[];
  readonly 'no-approval': readonly never[];
  readonly 'approval-other-revision': readonly { readonly review: string; readonly revision: string; readonly stands: boolean; readonly ref: EntryRef }[];
  /** Each approval whose commit, as the platform names it, isn't established as present before it (ADR 0005, 2026-10-19 amendment). */
  readonly 'approval-commit-not-established': readonly { readonly review: string; readonly revision: string; readonly stands: boolean; readonly ref: EntryRef }[];
  readonly 'approval-withdrawn': readonly { readonly review: string; readonly state: 'dismissed' | 'replaced'; readonly by: string; readonly ref: EntryRef }[];
  readonly 'approver-fact-unknown': readonly { readonly review: string; readonly actor: string | null; readonly facts: readonly ('human' | 'ai' | 'independence')[]; readonly ref: EntryRef }[];
  readonly 'ai-approver': readonly { readonly review: string; readonly actor: string | null; readonly ref: EntryRef }[];
  readonly acts: readonly SummaryActor[];
  /** `ranOn` is the commit it ran on, as question 3 states it. `retractedBy` is the correction that retracted it and its actor, whose facts are under acts. */
  readonly 'failing-outcome': readonly { readonly evidence: string; readonly ranOn: RanOn; readonly retractedBy: { readonly correction: string; readonly actor: string } | null; readonly ref: EntryRef }[];
  readonly 'evidence-revision': readonly { readonly evidence: string; readonly obligation: string; readonly revision: 'mismatch-established' | 'unknown'; readonly ref: EntryRef }[];
  readonly 'ci-config-edit': readonly { readonly evidence: string; readonly value: 'edits-ci-config' | 'unknown'; readonly paths: readonly string[]; readonly ref: EntryRef }[];
  readonly 'status-by-author': readonly { readonly evidence: string; readonly isAuthor: 'yes' | 'unknown'; readonly ref: EntryRef }[];
  readonly 'after-merge': readonly { readonly id: string; readonly kind: AfterMergeItem['kind']; readonly timing: Timing; readonly ref: EntryRef }[];
};

/** Why a condition can't be told, or may be incomplete: a source a run couldn't read, or an answer that states nothing it reads. */
export type SummaryShortfall =
  | { readonly kind: 'gap'; readonly run: string; readonly request: string; readonly questions: readonly QuestionNumber[]; readonly ref: EntryRef }
  | { readonly kind: 'answer'; readonly question: QuestionNumber; readonly status: 'none' | 'unknown'; readonly reason: string };

type ConditionOf<K extends SummaryConditionId> = { readonly id: K; readonly questions: readonly QuestionNumber[] } & (
  | { readonly state: 'holds'; readonly items: SummaryItems[K]; readonly incomplete: readonly SummaryShortfall[] }
  | { readonly state: 'not-recorded' }
  | { readonly state: 'unknown'; readonly because: readonly SummaryShortfall[] }
);
export type SummaryCondition = { [K in SummaryConditionId]: ConditionOf<K> }[SummaryConditionId];

type ShortOf = { readonly obligation: string; readonly unresolved: readonly DimensionName[] };

/** The auditor report's always-shown facts: every flag, the landed commit, and the obligations at merge. */
export type AuditorSummaryFacts = {
  readonly flags: readonly { readonly id: FlagId; readonly state: Flag['state']; readonly review: string | null }[];
  readonly landed: { readonly status: 'stated'; readonly sha: string; readonly method: MergeMethod; readonly relation: LandedRelation; readonly ref: EntryRef } | { readonly status: 'none' | 'unknown'; readonly reason: string };
  readonly obligations: { readonly status: 'stated'; readonly inForce: readonly string[]; readonly short: readonly ShortOf[] } | { readonly status: 'none' | 'unknown'; readonly reason: string };
};

/** The handoff report's always-shown facts: the facts at the head, and which obligations are short of resolved there. No flag is named. */
export type HandoffSummaryFacts = {
  readonly standing: readonly string[] | 'unknown';
  readonly independentHuman: Fact<'yes' | 'no'>['value'];
  readonly allAi: Fact<'yes' | 'no'>['value'];
  readonly obligationsShort: Fact<'yes' | 'no'>['value'];
  readonly short: readonly ShortOf[];
};

export type ReportSummary<Facts> = {
  /** The notices that apply, by ID, in the report's order: the summary's first line names them. */
  readonly notices: readonly string[];
  readonly facts: Facts;
  /** Every condition for this report, in the list's order. */
  readonly conditions: readonly SummaryCondition[];
};

/** A report's answers as the conditions read them, the same for both reports. Null where the answer states nothing to read. */
type View = {
  readonly kind: ReportKind;
  readonly gaps: (q: QuestionNumber) => readonly GapFacts[];
  readonly answer: (q: QuestionNumber) => Answer<unknown>;
  /** The head (handoff) or the merged head (auditor); null when question 1 doesn't state it. */
  readonly head: string | null;
  readonly headCommitRecorded: boolean;
  readonly policies: AuditorReport['policies'];
  readonly approvals: readonly {
    readonly review: string;
    readonly ref: EntryRef;
    readonly actor: string | null;
    readonly revision: string;
    readonly established: boolean;
    readonly stands: boolean;
    readonly withdrawn: { readonly state: 'dismissed' | 'replaced'; readonly by: string } | null;
    readonly human: string;
    readonly ai: string;
    readonly independence: string;
  }[] | null;
  readonly required: RequiredFacts | null;
  readonly evidence: EvidenceAtApprovalFacts['evidence'] | null;
  /** Evidence offered for each obligation, with its own values: at the head, or in each approval's snapshots. */
  readonly offered: readonly { readonly obligation: string; readonly evidence: readonly OfferedEvidence[] }[];
  /** The judgments the state holds, and the question that states them. */
  readonly judgments: readonly JudgmentFacts[];
  readonly judgmentsQuestion: QuestionNumber;
  readonly risks: readonly { readonly obligation: string; readonly acceptance: RiskAcceptance | LaterRiskAcceptance; readonly timing: Timing | null }[];
  /** Question 5's retractions: in the merge's snapshot, with their timing against it, or recorded before the head, with none. */
  readonly retractions: readonly (RecordedRetraction & { readonly retracts: string; readonly timing: Timing | null })[];
  readonly afterMerge: readonly AfterMergeItem[] | null;
};

const auditorKeys = ['changed', 'required', 'evidenceAtApproval', 'approvals', 'unresolved'] as const;
const handoffKeys = ['underReview', 'required', 'evidenceAtHead', 'approvals', 'unresolved'] as const;

const facts = <F>(a: Answer<F>): F | null => (a.status === 'stated' ? a.facts : null);

/** The summary of an auditor report, from its answers alone. */
export function summarizeAuditorReport(report: Omit<AuditorReport, 'summary'>): ReportSummary<AuditorSummaryFacts> {
  const { answers } = report;
  const changed = facts(answers.changed);
  const evidence = facts(answers.evidenceAtApproval);
  const approvals = facts(answers.approvals);
  const unresolved = facts(answers.unresolved);
  const view: View = {
    kind: 'auditor',
    gaps: (q) => report.gaps[auditorKeys[q - 1]!],
    answer: (q) => answers[auditorKeys[q - 1]!],
    head: changed?.mergedHead ?? null,
    headCommitRecorded: true,
    policies: report.policies,
    approvals:
      approvals?.approvals.map((a) => ({
        review: a.review,
        ref: a.ref,
        actor: a.actor,
        revision: a.revision,
        established: a.commitPresence.established,
        stands: a.stands,
        withdrawn: a.notStandingBecause === null || a.notStandingBecause.state === 'not-before-merge' ? null : { state: a.notStandingBecause.state, by: a.notStandingBecause.by },
        human: a.human.value,
        ai: a.ai.value,
        independence: a.independence.value,
      })) ?? null,
    required: facts(answers.required),
    evidence: evidence?.evidence ?? null,
    offered: evidence === null ? [] : evidence.approvals.flatMap((a) => [a.snapshot, ...a.revisions].flatMap((s) => s.obligations.map((o) => ({ obligation: o.obligation, evidence: o.evidence })))),
    judgments: unresolved?.obligations.flatMap((o) => o.judgments) ?? [],
    judgmentsQuestion: 5,
    risks:
      unresolved?.obligations.flatMap((o) => [
        ...o.riskAccepted.map((r) => ({ obligation: o.obligation, acceptance: r, timing: 'existed' as const })),
        ...o.riskRetracted.map((r) => ({ obligation: o.obligation, acceptance: r, timing: 'existed' as const })),
        ...o.riskAcceptedAfterMerge.map((r) => ({ obligation: o.obligation, acceptance: r, timing: r.timing })),
      ]) ?? [],
    retractions: unresolved?.retractions ?? [],
    afterMerge: unresolved?.afterMerge ?? (answers.unresolved.status === 'none' ? [] : null),
  };
  const obligations: AuditorSummaryFacts['obligations'] =
    answers.unresolved.status !== 'stated'
      ? { status: answers.unresolved.status, reason: answers.unresolved.reason }
      : { status: 'stated', inForce: answers.unresolved.facts.obligations.map((o) => o.obligation), short: shortOf(answers.unresolved.facts.obligations) };
  return {
    notices: report.notices.map((n) => n.id),
    facts: {
      flags: report.flags.map((f) => ({ id: f.id, state: f.state, review: f.review })),
      landed: changed === null ? { status: answers.changed.status as 'none' | 'unknown', reason: (answers.changed as { reason: string }).reason } : { status: 'stated', sha: changed.landed.sha, method: changed.landed.method, relation: changed.landed.relation, ref: changed.landed.ref },
      obligations,
    },
    conditions: conditionsOf(view),
  };
}

/** The summary of a handoff report, from its answers alone. */
export function summarizeHandoffReport(report: Omit<HandoffReport, 'summary'>): ReportSummary<HandoffSummaryFacts> {
  const { answers } = report;
  const underReview = facts(answers.underReview);
  const atHead = facts(answers.evidenceAtHead);
  const approvals = facts(answers.approvals);
  const unresolved = facts(answers.unresolved);
  const view: View = {
    kind: 'handoff',
    gaps: (q) => report.gaps[handoffKeys[q - 1]!],
    answer: (q) => answers[handoffKeys[q - 1]!],
    head: underReview?.head ?? null,
    headCommitRecorded: underReview !== null && underReview.commit !== null,
    policies: report.policies,
    approvals:
      approvals?.approvals.map((a) => ({
        review: a.review,
        ref: a.ref,
        actor: a.actor,
        revision: a.revision,
        established: a.commitPresence.established,
        stands: a.stands,
        withdrawn: a.notStandingBecause,
        human: a.human.value,
        ai: a.ai.value,
        independence: a.independence.value,
      })) ?? null,
    required: facts(answers.required),
    evidence: atHead?.evidence ?? null,
    offered: atHead?.obligations.map((o) => ({ obligation: o.obligation, evidence: o.evidence })) ?? [],
    judgments: atHead?.obligations.flatMap((o) => o.judgments) ?? [],
    judgmentsQuestion: 3,
    risks: unresolved?.obligations.flatMap((o) => [...o.riskAccepted, ...o.riskRetracted].map((acceptance) => ({ obligation: o.obligation, acceptance, timing: null }))) ?? [],
    retractions: unresolved?.retractions.map((r) => ({ ...r, timing: null })) ?? [],
    afterMerge: null,
  };
  const { headFacts } = report;
  return {
    notices: report.notices.map((n) => n.id),
    facts: {
      standing: headFacts.standing.reviews,
      independentHuman: headFacts.independentHuman.value,
      allAi: headFacts.allAi.value,
      obligationsShort: headFacts.obligationsShort.value,
      short: unresolved === null ? [] : shortOf(unresolved.obligations),
    },
    conditions: conditionsOf(view),
  };
}

function shortOf(obligations: readonly { readonly obligation: string; readonly unresolved: readonly DimensionName[] }[]): ShortOf[] {
  return obligations.filter((o) => o.unresolved.length > 0).map((o) => ({ obligation: o.obligation, unresolved: o.unresolved }));
}

function conditionsOf(view: View): SummaryCondition[] {
  return summaryConditions
    .filter((c) => (c.reports as readonly ReportKind[]).includes(view.kind))
    .map((c) => {
      const questions: readonly QuestionNumber[] = c.questions;
      const items = itemsOf(c.id, view);
      const short = shortfalls(c.id, questions, view);
      // `no-approval` and `head` hold with no items: the fact is the absence itself.
      const holds = c.id === 'no-approval' ? view.approvals !== null && view.approvals.length === 0 : c.id === 'head' ? view.head === null || !view.headCommitRecorded : items.length > 0;
      if (holds) return { id: c.id, questions, state: 'holds', items, incomplete: short } as SummaryCondition;
      if (short.length > 0) return { id: c.id, questions, state: 'unknown', because: short } as SummaryCondition;
      return { id: c.id, questions, state: 'not-recorded' } as SummaryCondition;
    });
}

/**
 * What can leave a condition untold: the unread sources that reach its questions, and the answers there that read
 * unknown. An answer of none means there is nothing to list; question 3 never reads none, since it lists the evidence
 * whether or not an obligation or an approval exists (ADR 0014, 2026-10-19 amendment). `head` reads question 1's
 * unknown as the fact itself.
 */
function shortfalls(id: SummaryConditionId, questions: readonly QuestionNumber[], view: View): SummaryShortfall[] {
  const out: SummaryShortfall[] = [];
  const byRequest = new Map<string, { run: string; request: string; questions: QuestionNumber[]; ref: EntryRef }>();
  for (const q of questions) {
    for (const g of view.gaps(q)) {
      const seen = byRequest.get(g.request);
      if (seen === undefined) byRequest.set(g.request, { run: g.run, request: g.request, questions: [q], ref: g.ref });
      else if (!seen.questions.includes(q)) seen.questions.push(q);
    }
  }
  for (const g of byRequest.values()) out.push({ kind: 'gap', ...g });
  for (const q of questions) {
    const a = view.answer(q);
    if (a.status === 'stated' || (id === 'head' && q === 1)) continue;
    if (a.status === 'unknown') out.push({ kind: 'answer', question: q, status: a.status, reason: a.reason });
  }
  return out;
}

function itemsOf(id: SummaryConditionId, view: View): SummaryItems[SummaryConditionId] {
  const approvals = view.approvals ?? [];
  const evidence = view.evidence ?? [];
  switch (id) {
    case 'unread-sources': {
      const byRequest = new Map<string, { run: string; request: string; questions: QuestionNumber[]; ref: EntryRef }>();
      for (const q of [1, 2, 3, 4, 5] as const) {
        for (const g of view.gaps(q)) {
          const seen = byRequest.get(g.request);
          if (seen === undefined) byRequest.set(g.request, { run: g.run, request: g.request, questions: [q], ref: g.ref });
          else seen.questions.push(q);
        }
      }
      return [...byRequest.values()];
    }
    case 'head':
      return view.head === null ? [{ head: null }] : view.headCommitRecorded ? [] : [{ head: view.head }];
    case 'policy-unknown':
      return view.policies.filter((p) => p.applies.value === 'unknown').map((p) => ({ policy: p.id, version: p.version }));
    case 'no-approval':
      return [];
    case 'approval-other-revision':
      return view.head === null ? [] : approvals.filter((a) => a.revision !== view.head).map((a) => ({ review: a.review, revision: a.revision, stands: a.stands, ref: a.ref }));
    case 'approval-commit-not-established':
      return approvals.filter((a) => !a.established).map((a) => ({ review: a.review, revision: a.revision, stands: a.stands, ref: a.ref }));
    case 'approval-withdrawn':
      return approvals.flatMap((a) => (a.withdrawn === null ? [] : [{ review: a.review, state: a.withdrawn.state, by: a.withdrawn.by, ref: a.ref }]));
    case 'approver-fact-unknown':
      return approvals.flatMap((a) => {
        const unknown = (['human', 'ai', 'independence'] as const).filter((f) => a[f] === 'unknown');
        return unknown.length === 0 ? [] : [{ review: a.review, actor: a.actor, facts: unknown, ref: a.ref }];
      });
    case 'ai-approver':
      return approvals.filter((a) => a.ai === 'yes').map((a) => ({ review: a.review, actor: a.actor, ref: a.ref }));
    case 'acts':
      return actsOf(view);
    case 'failing-outcome':
      return evidence.filter((e) => e.outcome === 'failure').map((e) => ({ evidence: e.id, ranOn: e.ranOn, retractedBy: e.retracted === null ? null : { correction: e.retracted.id, actor: e.retracted.actor }, ref: e.ref }));
    case 'evidence-revision': {
      const out: { evidence: string; obligation: string; revision: 'mismatch-established' | 'unknown'; ref: EntryRef }[] = [];
      for (const o of view.offered) {
        for (const e of o.evidence) {
          if (e.revision === 'match-established') continue;
          if (out.some((x) => x.evidence === e.id && x.obligation === o.obligation && x.revision === e.revision)) continue;
          out.push({ evidence: e.id, obligation: o.obligation, revision: e.revision, ref: e.ref });
        }
      }
      return out;
    }
    case 'ci-config-edit':
      return evidence.flatMap((e) => (e.ciConfigEdit === null || e.ciConfigEdit.value === 'no-ci-config-edit' ? [] : [{ evidence: e.id, value: e.ciConfigEdit.value, paths: e.ciConfigEdit.paths, ref: e.ref }]));
    case 'status-by-author':
      return evidence.flatMap((e) => (e.poster === null || e.poster.isAuthor === 'no' ? [] : [{ evidence: e.id, isAuthor: e.poster.isAuthor, ref: e.ref }]));
    case 'after-merge':
      return (view.afterMerge ?? []).map((i) => ({ id: i.id, kind: i.kind, timing: i.timing, ref: i.ref }));
  }
}

/**
 * Every act by a person the answers state, grouped by actor in the order the answers state them: question 2's links,
 * splits, and authorizations, question 3's links, retractions, and judgments, and question 5's risk acceptances and
 * retractions. An act stated in two answers is listed once, with the timing against the merge where one states it.
 */
function actsOf(view: View): SummaryActor[] {
  const acts = new Map<string, { actor: string; act: SummaryAct }>();
  const add = (actor: string | null, act: SummaryAct) => {
    if (actor === null) return;
    const seen = acts.get(act.id);
    if (seen === undefined) acts.set(act.id, { actor, act });
    else if ('timing' in seen.act && seen.act.timing === null && 'timing' in act && act.timing !== null) acts.set(act.id, { actor, act: { ...seen.act, timing: act.timing } as SummaryAct });
  };
  const independence = (f: ActorFacts) => f.independence.value;
  // A retraction core derived is no one's act, so it isn't listed by actor (ADR 0016).
  const retraction = (r: RecordedRetraction, retracts: string, question: QuestionNumber, timing: Timing | null) =>
    r.actorFacts === null ? undefined : add(r.actor, { kind: 'retraction', id: r.id, retracts, timing, question, ref: r.ref, independence: independence(r.actorFacts) });

  for (const o of view.required?.obligations ?? []) {
    for (const linked of [o.linked, o.partOf?.linked ?? null]) {
      if (linked === null) continue;
      const source = o.partOf?.source ?? o.source;
      add(linked.actor, { kind: 'link', id: linked.id, item: `${source.system} ${source.key}`, obligation: null, question: 2, ref: linked.ref, independence: null });
      if (linked.removed !== null) retraction(linked.removed, linked.id, 2, null);
    }
    if (o.partOf !== null && o.splitBy !== null) {
      const id = `split:${o.partOf.id}`;
      const seen = acts.get(id);
      if (seen !== undefined && seen.act.kind === 'split') acts.set(id, { ...seen, act: { ...seen.act, parts: [...seen.act.parts, o.id] } });
      else add(o.splitBy.actor, { kind: 'split', id, obligation: o.partOf.id, parts: [o.id], question: 2, ref: o.ref, independence: independence(o.splitBy.actorFacts) });
    }
    for (const a of o.authorizations) add(a.actor, { kind: 'authorization', id: a.id, obligation: a.obligation, counts: a.unmet.length === 0, question: 2, ref: a.ref, independence: a.independence.value });
  }
  for (const e of view.evidence ?? []) {
    for (const l of e.links) {
      add(l.actor, { kind: 'link', id: l.id, item: e.id, obligation: l.obligation, question: 3, ref: l.ref, independence: null });
      if (l.retracted !== null) retraction(l.retracted, l.id, 3, null);
    }
    if (e.retracted !== null) retraction(e.retracted, e.id, 3, null);
  }
  for (const j of view.judgments) {
    add(j.actor, { kind: 'judgment', id: j.id, obligation: j.obligation, value: j.value, counts: j.counts, question: view.judgmentsQuestion, ref: j.ref, independence: j.independence?.value ?? null });
  }
  for (const r of view.risks) add(r.acceptance.actor, { kind: 'risk-acceptance', id: r.acceptance.id, obligation: r.obligation, timing: r.timing, question: 5, ref: r.acceptance.ref, independence: independence(r.acceptance.actorFacts) });
  for (const r of view.retractions) retraction(r, r.retracts, 5, r.timing);
  for (const i of view.afterMerge ?? []) {
    if (i.kind === 'correction' && i.retracts !== null && i.actorFacts !== null) {
      add(i.actor, { kind: 'retraction', id: i.id, retracts: i.retracts.id, timing: i.timing, question: 5, ref: i.ref, independence: independence(i.actorFacts) });
    }
  }

  const byActor: { actor: string; acts: SummaryAct[] }[] = [];
  for (const { actor, act } of acts.values()) {
    const group = byActor.find((g) => g.actor === actor);
    if (group === undefined) byActor.push({ actor, acts: [act] });
    else group.acts.push(act);
  }
  return byActor;
}
