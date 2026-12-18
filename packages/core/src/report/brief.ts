import type { SourceTime } from '../input/collected.ts';
import { attemptKeyOf } from '../ledger/attempts.ts';
import { utcSeconds } from '../time/utc.ts';
import type { EvidenceAtHeadFacts, HandoffQuestionKey, HandoffReport, HandoffReview } from './handoff-report.ts';
import { handoffQuestionKeys } from './handoff-report.ts';
import type { AttentionItem, BriefAct, BriefApproval, BriefRequired, CheckOnCommit, CheckOutcome, FirstSeen, HandoffBrief, HandoffTimeline, NotKnown, TimelineEvent } from './handoff-brief.ts';
import { linkGapSentence } from './facts.ts';
import type { SummaryAct, SummaryConditionId, SummaryItems } from './summary.ts';

// The handoff brief (ADR 0015), from the structured handoff report alone. Every rule here
// reads the report's answers, head facts, and summary; none reads the ledger. The attention
// items are checked in the ADR's order, and only those that hold are listed.

type Evidence = EvidenceAtHeadFacts['evidence'][number];

/** Seconds on GitHub's clock, or null for any other clock or none. Only GitHub's clock orders the timeline. */
const github = (at: SourceTime): number | null => (at.basis === 'platform-recorded' && at.clock === 'github' ? utcSeconds(at.time) : null);
/** Seconds by any time the source gives, for ordering one check's attempts as question 3 does. */
const sourceSeconds = (at: SourceTime): number | null => (at.basis === 'unknown' ? null : utcSeconds(at.time));

/** The commit a piece of evidence's run names: the one it ran on, merged into the base, or was posted to. */
function namedCommit(e: Evidence): string | null {
  switch (e.ranOn.basis) {
    case 'platform-reported':
    case 'poster-stated':
      return e.ranOn.sha;
    case 'merge-of-head':
      return e.ranOn.head;
    case 'mismatch-stated':
    case 'unknown':
      return null;
  }
}

const outcomeOf = (e: Evidence): CheckOutcome => (e.run.source === 'status' && e.run.state === 'pending' ? 'pending' : e.outcome);

export function computeHandoffBrief(report: HandoffReport): HandoffBrief {
  const { answers, headFacts, summary } = report;
  const q1 = answers.underReview.status === 'stated' ? answers.underReview.facts : null;
  const q2 = answers.required;
  const q3 = answers.evidenceAtHead.status === 'stated' ? answers.evidenceAtHead.facts : null;
  const q4 = answers.approvals.status === 'stated' ? answers.approvals.facts : null;
  const q5 = answers.unresolved.status === 'stated' ? answers.unresolved.facts : null;
  const head = q1?.head ?? null;
  const evidence = q3?.evidence ?? [];
  /** A summary condition's items when it holds, otherwise null. */
  const holding = <K extends SummaryConditionId>(id: K): SummaryItems[K] | null => {
    const c = summary.conditions.find((x) => x.id === id);
    return c !== undefined && c.state === 'holds' ? (c.items as SummaryItems[K]) : null;
  };

  // --- Commits and checks ---
  const firstSeen = (sha: string): FirstSeen | null => {
    let best: Evidence | undefined;
    for (const e of evidence) {
      const t = github(e.at);
      if (namedCommit(e) !== sha || t === null) continue;
      const b = best === undefined ? null : github(best.at)!;
      if (b === null || t < b || (t === b && e.ref.seq < best!.ref.seq)) best = e;
    }
    return best === undefined ? null : { evidence: best.id, at: best.at, ref: best.ref };
  };
  const checksOn = (sha: string): CheckOnCommit[] => {
    const groups = new Map<string, Evidence[]>();
    for (const e of evidence) {
      if (namedCommit(e) !== sha) continue;
      const key = attemptKeyOf(e) ?? `item:${e.id}`;
      groups.set(key, [...(groups.get(key) ?? []), e]);
    }
    const bySourceTime = (a: Evidence, b: Evidence) => {
      const [x, y] = [sourceSeconds(a.at), sourceSeconds(b.at)];
      if (x !== null && y !== null && x !== y) return x - y;
      if ((x === null) !== (y === null)) return x === null ? 1 : -1;
      return a.ref.seq - b.ref.seq;
    };
    return [...groups.values()].map((g) => {
      const attempts = [...g].sort(bySourceTime);
      const first = attempts[0]!;
      return {
        name: first.name,
        source: first.run.source,
        ranOn: first.ranOn.basis as CheckOnCommit['ranOn'],
        poster: first.poster === null ? null : { actor: first.poster.actor, isAuthor: first.poster.isAuthor },
        attempts: attempts.map((e) => ({ evidence: e.id, ref: e.ref, outcome: outcomeOf(e), at: e.at, retracted: e.retracted === null ? null : { correction: e.retracted.id, actor: e.retracted.actor } })),
        latest: outcomeOf(attempts.at(-1)!),
        failed: attempts.some((e) => e.outcome === 'failure'),
      };
    });
  };
  const ci: HandoffBrief['ci'] =
    q3 !== null && head !== null
      ? { status: 'stated', head, checks: checksOn(head) }
      : { status: 'unknown', reason: answers.evidenceAtHead.status === 'stated' ? "The head isn't known." : answers.evidenceAtHead.reason };
  const onHead = head === null || q3 === null ? [] : evidence.filter((e) => namedCommit(e) === head);

  // --- The approvals the items name ---
  const approvals: BriefApproval[] = (q4?.approvals ?? []).map((a) => ({
    review: a.review,
    ref: a.ref,
    actor: a.actor,
    commit: a.revision,
    at: a.at,
    stands: a.stands,
    notStandingBecause: a.notStandingBecause,
    forHead: a.forHead.value,
    firstSeen: firstSeen(a.revision),
  }));
  const standing = headFacts.standing.reviews;
  const these = (q4?.approvals ?? []).filter((a) => a.forHead.value === 'yes');
  const maybe = standing === 'unknown' ? [] : (q4?.approvals ?? []).filter((a) => a.forHead.value === 'unknown');
  const prompters = new Set((q4?.prompters.established ?? []).flatMap((p) => (p.actor === null ? [] : [p.actor])));

  // --- Needs attention, in ADR 0015's order ---
  const attention: AttentionItem[] = [];
  const headUnknown = holding('head');
  if (headUnknown !== null) attention.push({ id: 'head-unknown', head: headUnknown[0]?.head ?? null });
  const gaps = new Map<string, { run: string; request: string; questions: HandoffQuestionKey[]; ref: (typeof report.gaps)['underReview'][number]['ref'] }>();
  for (const q of handoffQuestionKeys) {
    for (const g of report.gaps[q]) {
      const seen = gaps.get(g.request);
      if (seen === undefined) gaps.set(g.request, { run: g.run, request: g.request, questions: [q], ref: g.ref });
      else if (!seen.questions.includes(q)) seen.questions.push(q);
    }
  }
  if (gaps.size > 0) attention.push({ id: 'unread-sources', gaps: [...gaps.values()] });
  if (q4 !== null && standing !== 'unknown' && standing.length === 0) attention.push({ id: 'no-approval-for-head', approvals });
  const approvers = [...these, ...maybe];
  if (q4 !== null && approvers.length > 0 && headFacts.independentHuman.value !== 'yes') {
    const listed = approvers.map((a) => ({
      review: a.review,
      actor: a.actor,
      forHead: a.forHead.value,
      human: a.human.value,
      ai: a.ai.value,
      independence: a.independence.value,
      isAuthor: a.actor !== null && a.actor === q4.author,
      isPrompter: a.actor !== null && prompters.has(a.actor),
    }));
    attention.push({ id: 'no-independent-person', approvers: listed, canTell: !listed.every((a) => a.human === 'unknown' && a.independence === 'unknown') });
  }
  if (headFacts.allAi.value === 'yes') attention.push({ id: 'all-ai', approvals: these.map((a) => ({ review: a.review, actor: a.actor })) });
  const requests = (q4?.reviews ?? []).filter((r) => r.state === 'changes-requested' && r.standing?.stands === true);
  if (requests.length > 0) attention.push({ id: 'changes-requested', reviews: requests.map((r) => ({ review: r.review, ref: r.ref, actor: r.actor, commit: r.commit, at: r.at })) });
  const failed = ci.status === 'stated' ? ci.checks.filter((c) => c.failed) : [];
  if (failed.length > 0) attention.push({ id: 'failure-on-head', checks: failed });
  const edits = onHead.flatMap((e) => (e.ciConfigEdit === null || e.ciConfigEdit.value === 'no-ci-config-edit' ? [] : [{ evidence: e.id, value: e.ciConfigEdit.value, paths: e.ciConfigEdit.paths }]));
  if (edits.length > 0) attention.push({ id: 'ci-config-edit', evidence: edits });
  const open = (q5?.obligations ?? []).filter((o) => o.unresolved.length > 0);
  if (open.length > 0) attention.push({ id: 'requirement-unresolved', obligations: open.map((o) => ({ obligation: o.obligation, unresolved: o.unresolved })) });
  const acts = holding('acts') ?? [];
  const gated = (a: SummaryAct): a is BriefAct => a.kind === 'risk-acceptance' || a.kind === 'authorization' || a.kind === 'judgment' || a.kind === 'split';
  const actors = acts.map((x) => ({ actor: x.actor, acts: x.acts.filter(gated) }));
  const notIndependent = actors.map((x) => ({ actor: x.actor, acts: x.acts.filter((a) => a.independence === 'not-independent') })).filter((x) => x.acts.length > 0);
  if (notIndependent.length > 0) attention.push({ id: 'acts-not-independent', actors: notIndependent });
  const holds = (id: AttentionItem['id']) => attention.some((a) => a.id === id);

  // --- Not known: every unknown once, pointing to the item that states it (ADR 0015, 2026-10-20 amendment) ---
  const notKnown: NotKnown[] = [];
  if (headUnknown !== null) notKnown.push({ kind: 'head', head: headUnknown[0]?.head ?? null, item: 'head-unknown' });
  for (const q of handoffQuestionKeys) {
    const a = answers[q];
    if (a.status === 'unknown' && !(q === 'underReview' && headUnknown !== null)) notKnown.push({ kind: 'answer', question: q, reason: a.reason });
  }
  for (const c of summary.conditions) if (c.state === 'unknown') notKnown.push({ kind: 'condition', condition: c.id, because: c.because });
  if (standing === 'unknown') notKnown.push({ kind: 'head-fact', fact: 'standing', why: headFacts.standing.why });
  for (const f of ['independentHuman', 'allAi', 'obligationsShort'] as const) if (headFacts[f].value === 'unknown') notKnown.push({ kind: 'head-fact', fact: f, why: headFacts[f].why });
  for (const a of q4?.approvals ?? []) {
    if (a.forHead.value === 'unknown') notKnown.push({ kind: 'approval-for-head', review: a.review, actor: a.actor, why: a.forHead.why, item: holds('no-approval-for-head') ? 'no-approval-for-head' : null });
  }
  for (const a of approvers) {
    const unknown = (['human', 'ai', 'independence'] as const).filter((f) => a[f].value === 'unknown');
    if (unknown.length === 0) continue;
    const whys = Object.fromEntries(unknown.map((f) => [f, a[f].why]));
    notKnown.push({ kind: 'approver-fact', review: a.review, actor: a.actor, facts: unknown, whys, item: holds('no-independent-person') ? 'no-independent-person' : null });
  }
  for (const p of report.policies) if (p.applies.value === 'unknown') notKnown.push({ kind: 'policy', policy: p.id, why: p.applies.why });
  for (const e of onHead) if (e.ciConfigEdit?.value === 'unknown') notKnown.push({ kind: 'ci-config-edit', evidence: e.id, why: e.ciConfigEdit.why, item: 'ci-config-edit' });
  for (const e of onHead) if (e.poster?.isAuthor === 'unknown') notKnown.push({ kind: 'status-poster', evidence: e.id, why: e.poster.why });
  for (const x of holding('evidence-revision') ?? []) if (x.revision === 'unknown') notKnown.push({ kind: 'evidence-revision', evidence: x.evidence, obligation: x.obligation });
  for (const x of actors) for (const a of x.acts) if (a.independence === 'unknown') notKnown.push({ kind: 'act-independence', actor: x.actor, act: a.id });

  // --- The timeline, on GitHub's clock ---
  const events: (TimelineEvent & { readonly t: number; readonly seq: number })[] = [];
  const unseen: HandoffTimeline['unseen'][number][] = [];
  for (const r of q1?.revisions ?? []) {
    const seen = firstSeen(r.sha);
    if (seen === null) unseen.push({ sha: r.sha, at: r.at });
    else events.push({ kind: 'commit', sha: r.sha, firstSeen: seen, checks: checksOn(r.sha), t: github(seen.at)!, seq: seen.ref.seq });
  }
  const unplaced: HandoffReview[] = [];
  for (const r of q4?.reviews ?? []) {
    const t = github(r.at);
    if (t === null) {
      unplaced.push(r);
      continue;
    }
    const seen = r.commit === null ? null : firstSeen(r.commit);
    events.push({ kind: 'review', review: r, commitSeenBefore: r.commit === null ? null : seen !== null && github(seen.at)! < t, t, seq: r.ref.seq });
  }
  events.sort((a, b) => a.t - b.t || a.seq - b.seq);

  // --- Required ---
  const unresolvedOf = (id: string) => q5?.obligations.find((o) => o.obligation === id)?.unresolved ?? 'unknown';
  const required: BriefRequired =
    q2.status === 'stated'
      ? {
          status: 'stated',
          obligations: q2.facts.obligations.map((o) => ({ obligation: o.id, source: { system: o.source.system, key: o.source.key, part: o.source.part }, policy: o.policy?.id ?? null, unresolved: unresolvedOf(o.id) })),
          linkGap: q2.facts.linkGap,
        }
      : { status: q2.status, reason: q2.reason, policies: report.policies.map((p) => ({ id: p.id, applies: p.applies.value })), linkGap: linkGapSentence };

  return {
    change: report.change,
    ledgerHead: report.ledgerHead,
    read: q1 === null ? null : { run: q1.readBy.run, end: q1.readBy.end },
    head,
    attention,
    ci,
    timeline: { events: events.map(({ t: _t, seq: _seq, ...e }) => e), unseen, unplaced },
    notKnown,
    required,
    notices: report.notices.map((n) => n.id),
  };
}
