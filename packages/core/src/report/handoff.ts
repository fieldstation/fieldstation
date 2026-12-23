import { UNKNOWN_COMMIT_VERIFICATION } from '../input/collected.ts';
import type { EvidenceSnapshot, TypedEntry } from '../ledger/entries.ts';
import { skewToleranceSeconds } from '../ledger/ledger.ts';
import type { Answer, CommitPresence, Fact, PolicyFacts, RequiredFacts } from './auditor-report.ts';
import { checksOf, itemRef, ledgerFacts, list, lowerFirst, ref, state, type Cut, type ReadLedger } from './facts.ts';
import type { EvidenceAtHeadFacts, HandoffApprovalsFacts, HandoffNotice, HandoffReport, HandoffReview, HandoffUnresolvedFacts, HeadFacts, UnderReviewFacts } from './handoff-report.ts';
import { handoffGapQuestions, handoffQuestionKeys } from './handoff-report.ts';
import { unresolvedDimensions } from './resolved.ts';
import { summarizeHandoffReport } from './summary.ts';

// The handoff report (ADR 0010): the five questions at the ledger's current head, the
// latest collection entry's, for a ledger with no merge entry. Dimensions come from the
// latest assessment of each obligation at the head; everything recorded counts there,
// whatever its time. With no head, or a head whose commit isn't recorded, nothing is
// assessed, and the report never falls back to another commit.

const before =
  "Before any merge. This report is a view of the ledger at its current head, with no merge recorded. It changes as the PR and its ledger change. The record is the auditor report at merge. The ledger doesn't record whether this PR is still open or was closed without merging, so this report can't say which.";
// When the PR was last read, from the ledger alone (ADR 0010, 2026-10-19 amendment).
const readUpTo = (run: { readonly id: string; readonly end: string } | undefined): string =>
  run === undefined
    ? 'No collection entry records a run, so nothing collected from the PR is in it.'
    : `It holds what was collected up to run ${run.id}, which ended at ${run.end}: a push, review, or check after that isn't in it until a later run collects it.`;

export function computeHandoffReport(read: ReadLedger): HandoffReport {
  const facts = ledgerFacts(read);
  const { entries, errors, of, reviews, approvals, items, revisions, latestRun, linkGap } = facts;

  const opened = of('opened')[0];
  if (opened === undefined) throw new Error('handoffReport: the ledger has no readable opened entry, so it identifies no change');
  if (of('merge').length > 0) throw new Error('handoffReport: the PR is merged, so the record is its auditor report; the handoff report is for a PR with no merge');
  if (errors.length > 0) {
    throw new Error(
      `handoffReport: the ledger has no readable merge entry and ${errors.length} read error${errors.length === 1 ? '' : 's'} (${errors.map((e) => `line ${e.line}: ${e.kind}`).join('; ')}), so whether the PR merged can't be established from it`,
    );
  }
  const mergeGaps = latestRun?.unreached.filter((u) => u.affects.kind === 'merge') ?? [];
  if (latestRun !== undefined && mergeGaps.length > 0) {
    throw new Error(
      `handoffReport: the latest run, ${latestRun.run.id}, found the PR merged but couldn't read what the merge is built from (${mergeGaps.map((g) => g.request).join('; ')}), so the ledger records no merge yet. A later run that reads it records the merge, and then the auditor report is the record.`,
    );
  }

  // --- The current head (ADR 0010, The head) ---
  const head = latestRun?.head ?? null;
  const headCommit = head === null ? undefined : revisions.find((r) => r.sha === head);
  const assessedAt = headCommit === undefined ? null : head;
  const runRefs = latestRun === undefined ? [ref(opened)] : [ref(latestRun)];
  const revisionList = revisions.length === 0 ? 'No revision is recorded.' : `${revisions.length === 1 ? 'One revision is' : `${revisions.length} revisions are`} recorded (${list(revisions.map((r) => r.sha))}), but none is established as the current head, and the report doesn't fall back to one.`;
  const headUnknown =
    latestRun === undefined
      ? `No collection entry records the PR's head, so what is under review isn't known. ${revisionList}`
      : `The latest run, ${latestRun.run.id}, couldn't read the PR, so its head isn't known. ${revisionList}`;
  const unassessed: string | null =
    head === null ? `${headUnknown} Nothing is assessed without a head.` : assessedAt === null ? `The head, ${head}, is stated, but its commit isn't recorded, so nothing is assessed at it (ADR 0010).` : null;

  // The versions in force at the head: each criterion's latest version, or its parts once split (ADR 0006).
  const inForce = of('obligation').filter((o) => {
    if (o.parent !== null) return !of('obligation').some((x) => x.supersedes?.id === o.parent!.id);
    return !of('obligation').some((x) => x.supersedes?.id === o.id || x.parent?.id === o.id);
  });
  const assessments = new Map<string, TypedEntry<'assessment'>>();
  if (assessedAt !== null) for (const a of of('assessment')) if (a.revision === assessedAt && inForce.some((o) => o.id === a.obligation.id)) assessments.set(a.obligation.id, a);
  // Defensive: an assessment is written whenever the state at the head changes, so every obligation in force has one.
  const missing = assessedAt === null ? [] : inForce.filter((o) => !assessments.has(o.id)).map((o) => o.id);
  const cut: Cut = {
    seq: Infinity,
    head: assessedAt ?? '',
    existed: new Set(items.map((e) => e.id)),
    timing: () => 'existed',
    dimensions: new Map([...assessments].map(([id, a]) => [id, a.dimensions])),
    at: 'head',
    unassessed,
  };
  const assessmentRefs = [...assessments.values()].map(ref);
  const notAssessed = <F>(): Answer<F> | null =>
    unassessed !== null
      ? { status: 'unknown', reason: unassessed, provenance: runRefs }
      : missing.length > 0
        ? { status: 'unknown', reason: `${list(missing)} ${missing.length === 1 ? 'is' : 'are'} in force at the head, but no assessment there records ${missing.length === 1 ? 'it' : 'them'}.`, provenance: runRefs }
        : null;

  // --- 1. What is under review, at which head ---
  const paths = head === null ? undefined : of('changed-paths').filter((c) => c.revision === head).at(-1);
  const underReview: Answer<UnderReviewFacts> =
    head === null || latestRun === undefined
      ? { status: 'unknown', reason: headUnknown, provenance: runRefs }
      : {
          status: 'stated',
          provenance: [ref(latestRun), ...(headCommit === undefined ? [] : [ref(headCommit)]), ...(paths === undefined ? [] : [ref(paths)])],
          facts: {
            head,
            readBy: { run: latestRun.run.id, start: latestRun.run.start, end: latestRun.run.end, ref: ref(latestRun) },
            commit: headCommit === undefined ? null : { tree: headCommit.tree, at: headCommit.at, verification: headCommit.verification ?? UNKNOWN_COMMIT_VERIFICATION, ref: ref(headCommit) },
            revisions: revisions.map((r) => ({ sha: r.sha, tree: r.tree, at: r.at, verification: r.verification ?? UNKNOWN_COMMIT_VERIFICATION, ref: ref(r) })),
            changedPaths: paths === undefined ? null : { paths: paths.paths.map((p) => p.path), complete: paths.complete, ref: ref(paths) },
          },
        };

  // --- 2. What is required, and who set it ---
  // Without an assessed head, a policy's applicability can't be told, and only the tickets' obligations are listed (ADR 0010, 2026-10-15 amendment).
  const { policies: atHead, governance } = facts.policiesAt(cut);
  const policies: PolicyFacts[] = assessedAt !== null ? atHead : atHead.map((p) => ({ ...p, applies: { value: 'unknown', why: unassessed!, support: runRefs }, matched: [] }));
  const listed = assessedAt === null ? inForce.filter((o) => o.match === null) : inForce;
  let required: Answer<RequiredFacts>;
  if (listed.length > 0) {
    required = { status: 'stated', provenance: [...listed.map(ref), ...assessmentRefs], facts: { linkGap, obligations: listed.map((o) => facts.obligationFacts(o, cut)) } };
  } else {
    const untold = policies.filter((p) => p.applies.value === 'unknown');
    const policyText =
      policies.length === 0 ? 'No policy is in force.' : untold.length === 0 ? `No policy in force applies at the head: ${list(policies.map((p) => p.id))} (Policies, below).` : `Whether ${list(untold.map((p) => p.id))} ${untold.length === 1 ? 'applies' : 'apply'} isn't known (Policies, below).`;
    required = {
      status: untold.length === 0 ? 'none' : 'unknown',
      reason: `No ticket is linked to this change, so no obligation applies from one. ${policyText} ${linkGap}`,
      provenance: [ref(opened), ref(governance), ...runRefs],
    };
  }

  // --- 3. What evidence is there for this head ---
  const snapshot: EvidenceSnapshot = {
    revision: cut.head,
    skewToleranceSeconds,
    existed: items.map(itemRef),
    timingUnknown: [],
    obligations: inForce.flatMap((o) => (assessments.has(o.id) ? [{ obligation: itemRef(o), dimensions: assessments.get(o.id)!.dimensions }] : [])),
  };
  const atHeadStates = assessedAt === null ? [] : facts.reportSnapshot(snapshot, Infinity).obligations.map((o) => ({ ...o, assessment: ref(assessments.get(o.obligation)!) }));
  // With no obligation in force, the evidence is still listed, counting toward none (ADR 0010, 2026-10-19 amendment).
  const evidenceAtHead: Answer<EvidenceAtHeadFacts> = notAssessed() ?? {
    status: 'stated',
    provenance: inForce.length === 0 ? [ref(opened), ...runRefs] : assessmentRefs,
    facts: {
      head: cut.head,
      obligations: atHeadStates,
      // Each item's time, for the brief's "first seen" (ADR 0015, 2026-10-20 amendment). evidenceFacts lists them in recording order.
      evidence: facts.evidenceFacts().map((e, i) => ({ ...e, at: of('evidence')[i]!.at })),
      checks: checksOf(of('evidence')),
      claimsWithoutObligation: facts.claimsWithoutObligation(),
    },
  };

  // --- 4. Who has approved so far, and at which head ---
  const approvalFacts = approvals.map((a) => {
    const approver = facts.approverFacts(a);
    const w = facts.withdrawalsOf(a)[0];
    const stands = w === undefined;
    const forHead: Fact<'yes' | 'no'> =
      head === null
        ? { value: 'unknown', why: `The current head isn't known, so whether ${a.id} stands for it isn't either.`, support: runRefs }
        : !stands
          ? { value: 'no', why: `It doesn't stand: ${w.by.id} ${w.state === 'dismissed' ? 'dismissed' : 'replaced'} it.`, support: [ref(a), ref(w.by)] }
          : forHeadOf(a.commit, head, approver.commitPresence, [ref(a), ...runRefs]);
    return { ...approver, stands, notStandingBecause: w === undefined ? null : { state: w.state, by: w.by.id }, forHead };
  });
  // Every review, for the brief's timeline and its standing requests for changes (ADR 0015).
  const reviewFacts: HandoffReview[] = reviews.map((r) => {
    const w = facts.withdrawalsOf(r)[0];
    const reviewer = r.reviewer === null ? null : facts.actFacts(r.reviewer, r);
    return {
      review: r.id,
      ref: ref(r),
      actor: r.reviewer,
      reviewer: reviewer === null ? null : { human: reviewer.human.value, ai: reviewer.ai.value },
      state: r.state,
      commit: r.commit,
      at: r.at,
      dismisses: r.dismisses,
      dismissedBy: r.dismissedBy,
      standing: r.state === 'approved' || r.state === 'changes-requested' ? { stands: w === undefined, notStandingBecause: w === undefined ? null : { state: w.state, by: w.by.id } } : null,
    };
  });
  const approvalsAnswer: Answer<HandoffApprovalsFacts> = {
    status: 'stated',
    provenance: [...facts.whoRefs, ...approvals.flatMap(facts.approvalRefs), ...(approvals.length === 0 ? reviews.map(ref) : []), ...runRefs],
    facts: { ...facts.whoFacts, approvals: approvalFacts, reviews: reviewFacts },
  };

  // --- 5. What is unresolved now, and who accepted that risk ---
  // Every retraction recorded is stated, whatever it retracts (ADR 0010, 2026-10-19 amendment, #107).
  const retractions = of('correction').map((c) => ({ ...facts.retractionOf(c), retracts: c.corrects.id }));
  const unresolved: Answer<HandoffUnresolvedFacts> =
    notAssessed() ??
    (inForce.length === 0 && retractions.length === 0
      ? { status: 'none', reason: 'No obligation is in force at the head, and no retraction is recorded, so nothing is on record as unresolved.', provenance: [ref(opened), ...runRefs] }
      : {
          status: 'stated',
          provenance: [...assessmentRefs, ...retractions.map((r) => r.ref)],
          facts: {
            head: cut.head,
            splits: facts.splitsAt(inForce, cut),
            obligations: inForce.map((o) => {
              const s = state(o.id, assessments.get(o.id)!.dimensions);
              return { ...s, assessment: ref(assessments.get(o.id)!), unresolved: unresolvedDimensions(s.dimensions), riskAccepted: facts.riskAcceptedAt(o.id, cut), riskRetracted: facts.riskRetractedAt(o.id, cut) };
            }),
            retractions,
          },
        });

  const { gaps, unlessGaps } = facts.gapsBy(handoffQuestionKeys, handoffGapQuestions);
  const answers = {
    underReview: unlessGaps('underReview', underReview),
    required: unlessGaps('required', required),
    evidenceAtHead: unlessGaps('evidenceAtHead', evidenceAtHead),
    approvals: unlessGaps('approvals', approvalsAnswer),
    unresolved: unlessGaps('unresolved', unresolved),
  };

  const report: Omit<HandoffReport, 'summary'> = {
    change: opened.change,
    tenant: opened.tenant,
    mode: opened.mode,
    ledgerHead: ref(entries.at(-1)!),
    notices: [{ id: 'before-merge', why: `${before} ${readUpTo(latestRun?.run)}`, support: runRefs }, ...facts.notices().flatMap((n): HandoffNotice[] => (n.id === 'ledger-errors' ? [] : [{ id: n.id, why: n.why, support: n.support }]))],
    policies,
    answers,
    headFacts: headFactsOf(head, approvalFacts, answers.unresolved, runRefs),
    gaps,
  };
  return { ...report, summary: summarizeHandoffReport(report) };
}

/**
 * Whether a standing approval stands for the head (ADR 0010, 2026-10-19 amendment): `yes` when it names the head and
 * that commit is established as present before it, `unknown` when it names the head but the commit isn't, `no` otherwise.
 */
function forHeadOf(commit: string, head: string, presence: CommitPresence, support: Fact<'yes' | 'no'>['support']): Fact<'yes' | 'no'> {
  if (commit !== head) return { value: 'no', why: presence.established ? `It approved ${commit}, not the current head, ${head}.` : `GitHub names ${commit}, not the current head, ${head}.`, support };
  if (presence.established) return { value: 'yes', why: `It stands, and it approved the current head, ${head}.`, support };
  return {
    value: 'unknown',
    why: `It stands, and GitHub names the current head, ${head}, but nothing establishes that commit as present before the approval, so whether the reviewer saw it isn't known.`,
    support: [...support, ...presence.support.filter((s) => !support.some((x) => x.seq === s.seq))],
  };
}

/**
 * The facts the approval flags rest on, at the head (ADR 0010), from questions 4 and 5. No flag is named. An approval
 * whose standing for the head is `unknown` counts toward none of them: a fact it could change reads `unknown`, and
 * every fact names it (ADR 0010, 2026-10-19 amendment).
 */
function headFactsOf(head: string | null, approvals: HandoffApprovalsFacts['approvals'], unresolved: Answer<HandoffUnresolvedFacts>, runRefs: HeadFacts['standing']['support']): HeadFacts {
  const open = unresolved.status === 'stated' ? unresolved.facts.obligations.filter((o) => o.unresolved.length > 0) : [];
  const short: Fact<'yes' | 'no'> =
    unresolved.status !== 'stated'
      ? unresolved.status === 'none'
        ? { value: 'no', why: 'No obligation is in force at the head (question 5).', support: unresolved.provenance }
        : { value: 'unknown', why: `Question 5 is unknown: ${lowerFirst(unresolved.reason)}`, support: unresolved.provenance }
      : unresolved.facts.obligations.length === 0
        ? { value: 'no', why: 'No obligation is in force at the head (question 5).', support: unresolved.provenance }
        : open.length === 0
        ? { value: 'no', why: 'Every obligation in force at the head is resolved on all six dimensions (question 5).', support: unresolved.provenance }
        : { value: 'yes', why: `${list(open.map((o) => `${o.obligation} (${list(o.unresolved)})`))} ${open.length === 1 ? 'is' : 'are'} short of resolved at the head (question 5).`, support: unresolved.provenance };
  if (head === null) {
    const why = "The current head isn't known, so which approvals stand for it isn't either.";
    return { standing: { reviews: 'unknown', why, support: runRefs }, independentHuman: { value: 'unknown', why, support: runRefs }, allAi: { value: 'unknown', why, support: runRefs }, obligationsShort: short };
  }
  const these = approvals.filter((a) => a.forHead.value === 'yes');
  const maybe = approvals.filter((a) => a.forHead.value === 'unknown');
  const support = [...(these.length === 0 && maybe.length === 0 ? runRefs : []), ...[...these, ...maybe].flatMap((a) => [a.ref, ...a.human.support, ...a.ai.support])];
  const none = 'No approval stands for the current head.';
  // Every fact names an approval whose standing for the head is unknown, and says whether counting it could change the fact.
  const unknownFor = maybe.length === 0 ? '' : `whether ${list(maybe.map((a) => a.review))} ${maybe.length === 1 ? 'stands' : 'stand'} for the head isn't known (question 4)`;
  const named = (why: string, could: boolean): string => (maybe.length === 0 ? why : `${why} ${unknownFor.charAt(0).toUpperCase()}${unknownFor.slice(1)}, and counting ${maybe.length === 1 ? 'it' : 'them'} ${could ? 'could change this' : "wouldn't change this"}.`);

  const independent = (a: (typeof approvals)[number]) => a.human.value === 'yes' && a.independence.value === 'independent';
  const human = these.find(independent);
  const humanMaybe = maybe.filter(independent);
  const independentHuman: Fact<'yes' | 'no'> =
    human !== undefined
      ? { value: 'yes', why: named(`${human.review} is from an actor whose human fact is yes and who is independent.`, false), support }
      : humanMaybe.length > 0
        ? { value: 'unknown', why: named(`${these.length === 0 ? none : 'No approval standing for the head is from an actor whose human fact is yes and who is independent.'} ${list(humanMaybe.map((a) => a.review))} ${humanMaybe.length === 1 ? 'is' : 'are'} from an actor whose human fact is yes and who is independent.`, true), support }
        : { value: 'no', why: named(these.length === 0 ? none : `No approval standing for the head is from an actor whose human fact is yes and who is independent: ${list(these.map((a) => `${a.review} (human ${a.human.value}, independence ${a.independence.value})`))}.`, false), support };

  const allAiOf = (as: typeof approvals): { value: 'yes' | 'no' | 'unknown'; why: string } => {
    const notAi = as.find((a) => a.ai.value === 'no');
    const unknownAi = as.filter((a) => a.ai.value === 'unknown');
    return as.length === 0
      ? { value: 'no', why: none }
      : notAi !== undefined
        ? { value: 'no', why: `${notAi.review} is from an actor whose AI fact is no.` }
        : unknownAi.length > 0
          ? { value: 'unknown', why: `No approval standing for the head is from an actor whose AI fact is no, and the AI fact for ${list(unknownAi.map((a) => a.review))} is unknown.` }
          : { value: 'yes', why: `Every approval standing for the head is from an actor whose AI fact is yes: ${list(as.map((a) => a.review))}.` };
  };
  // Counting more approvals only moves a set's value from yes toward no, so with some standing the extremes decide it.
  // With none, any one approval whose AI fact isn't no would change "no".
  const ai = allAiOf(these);
  const aiCould = these.length === 0 ? maybe.some((a) => a.ai.value !== 'no') : allAiOf([...these, ...maybe]).value !== ai.value;
  const allAi: Fact<'yes' | 'no'> = { value: aiCould ? 'unknown' : ai.value, why: named(ai.why, aiCould), support };

  return {
    standing: {
      reviews: these.map((a) => a.review),
      why: named(these.length === 0 ? `${none} Each approval says why (question 4).` : `${list(these.map((a) => a.review))} ${these.length === 1 ? 'stands' : 'stand'} for the current head, ${head}.`, true),
      support,
    },
    independentHuman,
    allAi,
    obligationsShort: short,
  };
}
