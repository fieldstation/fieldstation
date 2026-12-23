import type { EvidenceSnapshot, TypedEntry } from '../ledger/entries.ts';
import { UNKNOWN_COMMIT_VERIFICATION, type SourceTime } from '../input/collected.ts';
import { skewToleranceSeconds } from '../ledger/ledger.ts';
import { declaredRunBy } from '../ledger/run-by.ts';
import { timing } from '../ledger/timing.ts';
import { summarizeAuditorReport } from './summary.ts';
import type {
  AfterMergeItem,
  Answer,
  ApprovalsFacts,
  AuditorReport,
  ChangedFacts,
  EvidenceAtApprovalFacts,
  Flag,
  ItemTiming,
  MergeRetraction,
  NotStanding,
  RequiredFacts,
  UnresolvedFacts,
  Withdrawal,
} from './auditor-report.ts';
import { gapQuestions, questionKeys } from './auditor-report.ts';
import { checksOf, flat, isSnapshotItem, itemRef, ledgerFacts, list, ref, state, type ApprovalEntry, type Cut, type ReadLedger } from './facts.ts';
import { unresolvedDimensions } from './resolved.ts';

// Answers the five auditor questions (AGENTS.md) from the ledger alone. Values
// come from what the ledger records: snapshots as computed at each approval and at
// the merge, actor facts as recorded. Questions 2 and 5 answer from the merge's
// latest snapshot, so nothing recorded after the merge changes them (ADR 0008).
// What the report derives itself is which approvals stand at merge and the flags
// (ADR 0005, ADR 0008) and what came after the merge. An approver's facts are
// those recorded before the approval, and their independence the value recorded
// with it: a governance change or a participant recorded later never improves it
// (ADR 0006), and question 4 shows a later value beside it. The facts both
// reports state are in facts.ts.

export function computeAuditorReport(read: ReadLedger): AuditorReport {
  const facts = ledgerFacts(read);
  const { entries, errors, of, reviews, approvals, items, retractedBy, obligationById, revised, revisions, linkGap } = facts;

  const opened = of('opened')[0];
  if (opened === undefined) throw new Error('auditorReport: the ledger has no readable opened entry, so it identifies no change');
  const merge = of('merge')[0];
  if (merge === undefined && errors.length > 0) {
    // The merge entry cites the entries behind its snapshot, so a damaged one makes it unreadable too.
    throw new Error(
      `auditorReport: the ledger has no readable merge entry and ${errors.length} read error${errors.length === 1 ? '' : 's'} (${errors.map((e) => `line ${e.line}: ${e.kind}`).join('; ')}), so whether the PR merged can't be established from it`,
    );
  }
  if (merge === undefined) {
    throw new Error("auditorReport: the PR isn't merged, so it has no auditor report; the handoff report is for a PR with no merge");
  }
  const mergedHead = merge.headAtMerge;
  const head = entries.at(-1)!;

  // --- The state at merge: the merge's latest snapshot (ADR 0008) ---
  const mergeRevisions = of('snapshot-revised').filter((s) => s.of.id === merge.id);
  const atMerge: EvidenceSnapshot = mergeRevisions.at(-1)?.snapshot ?? merge.snapshot;
  const existedAtMerge = new Set(atMerge.existed.map((i) => i.id));
  const listedAtMerge = new Set([...existedAtMerge, ...atMerge.timingUnknown.map((i) => i.id), ...atMerge.obligations.map((o) => o.obligation.id)]);
  const timingAtMerge = (at: SourceTime) => timing(at, merge.at);
  const dimensionsAt = new Map(atMerge.obligations.map((o) => [o.obligation.id, o.dimensions]));
  const cut: Cut = { seq: merge.seq, head: mergedHead, existed: existedAtMerge, timing: timingAtMerge, dimensions: dimensionsAt, at: 'merge', unassessed: null };

  // --- Approvals that stand at merge (ADR 0003, Revision identity; ADR 0005; ADR 0008) ---
  /**
   * In order: an approval not established as before the merge never stands; then a dismissal, then
   * a replacing review, withdraws it, unless that withdrawal is established as after the merge.
   */
  const standing = (approval: ApprovalEntry): { stands: boolean; notStandingBecause: NotStanding | null; withdrawnAfterMerge: Withdrawal | null } => {
    const at = timingAtMerge(approval.at);
    if (at !== 'existed') return { stands: false, notStandingBecause: { state: 'not-before-merge', timing: at }, withdrawnAfterMerge: null };
    const withdrawals = facts.withdrawalsOf(approval);
    const counts = withdrawals.find((w) => timingAtMerge(w.by.at) !== 'after');
    if (counts !== undefined) return { stands: false, notStandingBecause: { state: counts.state, by: counts.by.id }, withdrawnAfterMerge: null };
    const later = withdrawals[0];
    return { stands: true, notStandingBecause: null, withdrawnAfterMerge: later === undefined ? null : { state: later.state, by: later.by.id } };
  };

  // --- 1. What changed ---
  const standingApprovals = approvals.filter((a) => standing(a).stands);
  const onLanded = of('evidence').filter((e) => e.ranOn.basis === 'platform-reported' && e.ranOn.sha === merge.landed);
  const statedOnLanded = of('evidence').filter((e) => e.ranOn.basis === 'poster-stated' && e.ranOn.sha === merge.landed);
  const outcomeRef = (e: (typeof onLanded)[number]) => ({ ...itemRef(e), outcome: e.outcome, run: e.run });
  // ADR 0005, 2026-10-19 amendment: an approval is for the landed commit only when the commit it names is established
  // as present before it. One that names it without that makes it unknown, as the flag is undetermined (#119).
  const namingLanded = standingApprovals.filter((a) => a.commit === merge.landed).map((a) => ({ a, presence: facts.approverFacts(a).commitPresence }));
  const establishedOnLanded = namingLanded.filter((n) => n.presence.established);
  const landedApproved: ChangedFacts['landed']['approved'] =
    establishedOnLanded.length > 0
      ? {
          value: 'yes',
          why: `${establishedOnLanded.length === 1 ? 'Its commit is' : 'The commit each names is'} established as present before it (question 4).`,
          support: [...establishedOnLanded.flatMap((n) => [ref(n.a), ...n.presence.support]), ref(merge)],
          approvals: establishedOnLanded.map((n) => itemRef(n.a)),
        }
      : namingLanded.length > 0
        ? {
            value: 'unknown',
            why: "Nothing establishes that commit as present before the approval, so whether the reviewer saw it isn't known (question 4; Flags, approved-revision-not-merged).",
            support: [...namingLanded.flatMap((n) => [ref(n.a), ...n.presence.support]), ref(merge)],
            approvals: namingLanded.map((n) => itemRef(n.a)),
          }
        : { value: 'no', why: 'No approval standing at merge is for the landed commit.', support: [ref(merge)], approvals: [] };
  const changed: Answer<ChangedFacts> = {
    status: 'stated',
    provenance: [...revisions.map(ref), ref(merge)],
    facts: {
      revisions: revisions.map((r) => ({ sha: r.sha, tree: r.tree, at: r.at, verification: r.verification ?? UNKNOWN_COMMIT_VERIFICATION, ref: ref(r) })),
      mergedHead,
      mergedBy: merge.by,
      mergedAt: merge.at,
      landed: {
        sha: merge.landed,
        method: merge.method,
        relation: merge.relation,
        approved: landedApproved,
        evidenceRanOn: {
          atMerge: onLanded.filter((e) => existedAtMerge.has(e.id)).map(outcomeRef),
          notAtMerge: onLanded.filter((e) => !existedAtMerge.has(e.id)).map(outcomeRef),
        },
        posterStatedOn: {
          atMerge: statedOnLanded.filter((e) => existedAtMerge.has(e.id)).map(outcomeRef),
          notAtMerge: statedOnLanded.filter((e) => !existedAtMerge.has(e.id)).map(outcomeRef),
        },
        ref: ref(merge),
      },
    },
  };

  // --- The obligations at merge, used by questions 2 and 5: those in the merge's latest snapshot (ADR 0008) ---
  const obligations = atMerge.obligations.flatMap((o) => obligationById.get(o.obligation.id) ?? []);
  // Defensive: the merge's snapshot cites each obligation in its support, so a reader that checks support refuses the merge entry first.
  const unreadable = atMerge.obligations.filter((o) => !obligationById.has(o.obligation.id)).map((o) => o.obligation.id);
  const atMergeRefs = [ref(merge), ...mergeRevisions.slice(-1).map(ref)];

  // --- 2. What was required, and who set it ---
  const { policies, governance: governanceAtMerge } = facts.policiesAt(cut);
  const later = of('obligation').filter((o) => !listedAtMerge.has(o.id) && timingAtMerge(o.at) !== 'existed');
  let required: Answer<RequiredFacts>;
  if (unreadable.length > 0) {
    required = { status: 'unknown', reason: `The merge's snapshot names ${list(unreadable)}, but no readable entry records ${unreadable.length === 1 ? 'it' : 'them'}.`, provenance: atMergeRefs };
  } else if (obligations.length === 0) {
    // ADR 0006: none only when no policy in force can apply; a policy that can't be told makes the answer unknown.
    const untold = policies.filter((p) => p.applies.value === 'unknown');
    const afterMerge = later.length === 0 ? '' : ` ${list(later.map((o) => o.id))} ${later.length === 1 ? 'was' : 'were'} recorded after the merge or with timing unknown against it (question 5, After the merge).`;
    const policyText =
      policies.length === 0 ? 'No policy is in force at merge.' : untold.length === 0 ? `No policy in force at merge applies: ${list(policies.map((p) => p.id))} (Policies, below).` : `Whether ${list(untold.map((p) => p.id))} ${untold.length === 1 ? 'applies' : 'apply'} isn't known (Policies, below).`;
    required = {
      status: untold.length === 0 ? 'none' : 'unknown',
      reason: `No ticket is linked to this change at merge, so no obligation applies from one.${afterMerge} ${policyText} ${linkGap}`,
      provenance: [ref(opened), ref(governanceAtMerge), ...atMergeRefs],
    };
  } else {
    required = {
      status: 'stated',
      provenance: [...obligations.map(ref), ...atMergeRefs],
      facts: { linkGap, obligations: obligations.map((o) => facts.obligationFacts(o, cut)) },
    };
  }

  // --- 3. What evidence existed when it was approved ---
  // With no approval, the evidence is still listed, with no approval to hold it against (ADR 0014, 2026-10-19 amendment).
  const evidenceAtApproval: Answer<EvidenceAtApprovalFacts> = {
    status: 'stated',
    provenance: approvals.length === 0 ? (reviews.length > 0 ? reviews.map(ref) : [ref(merge)]) : approvals.flatMap((a) => [ref(a), ...revised(a.id).map(ref)]),
    facts: {
      skewToleranceSeconds,
      evidence: facts.evidenceFacts(),
      checks: checksOf(of('evidence')),
      claimsWithoutObligation: facts.claimsWithoutObligation(),
      approvals: approvals.map((a) => ({
        review: a.id,
        ref: ref(a),
        atMerge: timingAtMerge(a.at),
        snapshot: facts.reportSnapshot(a.snapshot, a.seq),
        revisions: revised(a.id).map((r) => ({
          ...facts.reportSnapshot(r.snapshot, a.seq),
          ref: ref(r),
          collectedAfterApproval: r.snapshot.existed.filter((i) => i.ref.seq > a.seq),
        })),
        items: items.map(
          (e): ItemTiming => ({ id: e.id, ref: ref(e), timing: timing(e.at, a.at), collectedAfterApproval: e.seq > a.seq, retractedBy: retractedBy(e.id) }),
        ),
      })),
    },
  };

  // --- 4. Who approved it, human or AI, and were they independent ---
  const approvalFacts = approvals.map((a) => ({ ...facts.approverFacts(a), ...standing(a) }));
  const approvalsAnswer: Answer<ApprovalsFacts> = {
    status: 'stated',
    provenance: [...facts.whoRefs, ...approvals.flatMap(facts.approvalRefs), ...(approvals.length === 0 ? reviews.map(ref) : []), ref(merge)],
    facts: { ...facts.whoFacts, approvals: approvalFacts },
  };

  // --- Flags (ADR 0005): only approvals that stand at merge ---
  const standingFacts = approvalFacts.filter((a) => a.stands);
  const supportOf = (as: typeof standingFacts) => [...as.flatMap((a) => [a.ref, ...a.human.support, ...a.ai.support])];
  const flags: Flag[] = [];
  if (!standingFacts.some((a) => a.human.value === 'yes' && a.independence.value === 'independent')) {
    flags.push({
      id: 'no-independent-human-approval',
      state: 'raised',
      review: null,
      why:
        standingFacts.length === 0
          ? 'No approval stands at merge.'
          : `No approval that stands at merge is from an actor whose human fact is yes and who is independent: ${list(standingFacts.map((a) => `${a.review} (human ${a.human.value}, independence ${a.independence.value})`))}.`,
      support: standingFacts.length === 0 ? [ref(merge)] : supportOf(standingFacts),
    });
  }
  if (standingFacts.length > 0 && !standingFacts.some((a) => a.ai.value === 'no')) {
    const unknown = standingFacts.filter((a) => a.ai.value !== 'yes');
    flags.push(
      unknown.length === 0
        ? { id: 'only-ai-approval', state: 'raised', review: null, why: `Every approval that stands at merge is from an actor whose AI fact is yes: ${list(standingFacts.map((a) => a.review))}.`, support: supportOf(standingFacts) }
        : {
            id: 'only-ai-approval',
            state: 'undetermined',
            review: null,
            why: `No approval that stands at merge is from an actor whose AI fact is no, and the AI fact for ${list(unknown.map((a) => a.review))} is unknown, so whether only AI approved can't be established.`,
            support: supportOf(standingFacts),
          },
    );
  }
  // ADR 0005, 2026-10-19 amendment: another commit raises it, established or not, since every move seen went forward.
  // The merged head undetermines it unless that commit is established as present before the approval.
  for (const a of standingFacts) {
    const p = a.commitPresence;
    const support = [a.ref, ...p.support.filter((s) => s.seq !== a.ref.seq), ref(merge)];
    if (a.revision !== mergedHead) {
      const why = p.established
        ? `${a.review} approved ${a.revision}, but the revision merged is ${mergedHead}.`
        : `GitHub names ${a.revision} for ${a.review}, and that commit isn't established as present before the approval (question 4). The revision merged is ${mergedHead}.`;
      flags.push({ id: 'approved-revision-not-merged', state: 'raised', review: a.review, why, support });
    } else if (!p.established) {
      flags.push({
        id: 'approved-revision-not-merged',
        state: 'undetermined',
        review: a.review,
        why: `GitHub names the revision merged, ${mergedHead}, for ${a.review}, but nothing recorded establishes that commit as present before the approval (question 4), so that the reviewer saw it isn't established.`,
        support,
      });
    }
  }
  for (const a of standingApprovals) {
    const latestRevision = revised(a.id).at(-1);
    const latest = latestRevision?.snapshot ?? a.snapshot;
    const short = latest.obligations
      .map((o) => ({ id: o.obligation.id, dims: unresolvedDimensions(flat(o.dimensions)), values: flat(o.dimensions) }))
      .filter((o) => o.dims.length > 0);
    if (short.length === 0) continue;
    const which = latestRevision === undefined ? 'its snapshot' : 'its latest revised snapshot';
    flags.push({
      id: 'approved-while-obligations-unresolved',
      state: 'raised',
      review: a.id,
      why: `In ${which}, ${list(short.map((o) => `${o.id} was unresolved in ${list(o.dims.map((d) => `${d} (${o.values[d]})`))}`))}.`,
      support: [ref(a), ...(latestRevision === undefined ? [] : [ref(latestRevision)])],
    });
  }

  // --- 5. What stayed unresolved, and who accepted the risk: at merge, then what came after (ADR 0008) ---
  // A version split into parts is in the state through them, whatever its own time (a policy's is unknown).
  const splitAtMerge = new Set(atMerge.obligations.flatMap((o) => obligationById.get(o.obligation.id)?.parent?.id ?? []));
  const afterMerge: AfterMergeItem[] = entries.flatMap((e): AfterMergeItem[] => {
    if (!(isSnapshotItem(e) || e.kind === 'obligation' || e.kind === 'review') || listedAtMerge.has(e.id) || splitAtMerge.has(e.id)) return [];
    const t = timingAtMerge(e.at);
    // An obligation version or a review is in the list by its own time. A claim, evidence, link, or
    // judgment is in it whenever no merge snapshot lists it, which with a readable ledger means it isn't `existed`.
    if (t === 'existed' && !isSnapshotItem(e)) return [];
    return [{
      id: e.id,
      ref: ref(e),
      kind: e.kind,
      at: e.at,
      timing: t,
      retracts: e.kind === 'correction' ? { id: e.corrects.id, countedAtMerge: existedAtMerge.has(e.corrects.id) || dimensionsAt.has(e.corrects.id), reason: e.reason } : null,
      // ADR 0011: who made an act the report states rather than gates.
      ...((e.kind === 'correction' || e.kind === 'risk-accepted') && e.actor !== null ? { actor: e.actor, actorFacts: facts.actFacts(e.actor, e) } : { actor: null, actorFacts: null }),
      runBy: declaredRunBy(e as never),
      reviewState: e.kind === 'review' ? e.state : null,
      evidence: e.kind === 'evidence' ? { kind: e.evidenceKind, outcome: e.outcome, run: e.run, ranOn: e.ranOn } : null,
    }];
  });
  // ADR 0011: who retracted what before the merge, stated whether or not anyone approved.
  const retractions: MergeRetraction[] = of('correction')
    .filter((c) => listedAtMerge.has(c.id))
    .map((c) => ({ ...facts.retractionOf(c), retracts: c.corrects.id, timing: existedAtMerge.has(c.id) ? 'existed' : 'timing-unknown' }));
  let unresolved: Answer<UnresolvedFacts>;
  if (unreadable.length > 0) {
    unresolved = { status: 'unknown', reason: `The merge's snapshot names ${list(unreadable)}, but no readable entry records ${unreadable.length === 1 ? 'it' : 'them'}.`, provenance: atMergeRefs };
  } else if (obligations.length === 0 && retractions.length === 0 && afterMerge.length === 0) {
    unresolved = { status: 'none', reason: "No obligation applied at merge, the merge's snapshot lists no retraction, and nothing is recorded after it, so nothing is on record as unresolved.", provenance: [ref(opened), ...atMergeRefs] };
  } else {
    unresolved = {
      status: 'stated',
      provenance: atMergeRefs,
      facts: {
        atMerge: {
          merge: ref(merge),
          revisedBy: mergeRevisions.map(ref),
          existed: atMerge.existed,
          timingUnknown: atMerge.timingUnknown,
          collectedAfterMerge: atMerge.existed.filter((i) => i.ref.seq > merge.seq),
        },
        splits: facts.splitsAt(obligations, cut),
        obligations: obligations.map((o) => {
          const s = state(o.id, dimensionsAt.get(o.id)!);
          return {
            ...s,
            atRevision: mergedHead,
            unresolved: unresolvedDimensions(s.dimensions),
            riskAccepted: facts.riskAcceptedAt(o.id, cut),
            riskRetracted: facts.riskRetractedAt(o.id, cut),
            riskAcceptedAfterMerge: of('risk-accepted')
              .filter((r) => r.obligation === o.id && !existedAtMerge.has(r.id))
              .map((r) => ({ id: r.id, ref: ref(r), actor: r.actor, actorFacts: facts.actFacts(r.actor, r), runBy: declaredRunBy(r), scope: r.scope, reason: r.reason, at: r.at, timing: timingAtMerge(r.at), ...(r.attestation !== undefined ? { attestation: r.attestation } : {}) })),
            judgments: facts.judgmentsIn(atMerge, atMerge.obligations.find((x) => x.obligation.id === o.id)!, merge.seq),
          };
        }),
        retractions,
        afterMerge,
      },
    };
  }

  // --- Sources the latest run couldn't read (ADR 0009) ---
  const { gaps, unlessGaps } = facts.gapsBy(questionKeys, gapQuestions);

  const report: Omit<AuditorReport, 'summary'> = {
    change: opened.change,
    tenant: opened.tenant,
    mode: opened.mode,
    ledgerHead: ref(head),
    notices: facts.notices(),
    policies,
    answers: {
      changed: unlessGaps('changed', changed),
      required: unlessGaps('required', required),
      evidenceAtApproval: unlessGaps('evidenceAtApproval', evidenceAtApproval),
      approvals: unlessGaps('approvals', approvalsAnswer),
      unresolved: unlessGaps('unresolved', unresolved),
    },
    gaps,
    flags,
  };
  return { ...report, summary: summarizeAuditorReport(report) };
}
