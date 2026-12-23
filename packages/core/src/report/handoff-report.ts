import type { Affects, ChangeId, CommitVerification, ReviewState, SourceTime } from '../input/collected.ts';
import type {
  Answer,
  ApprovalsFacts,
  DimensionName,
  EntryRef,
  EvidenceAtApprovalFacts,
  Fact,
  GapFacts,
  JudgmentFacts,
  ObligationState,
  OfferedEvidence,
  PolicyFacts,
  RequiredFacts,
  RecordedRetraction,
  UnresolvedFacts,
  Withdrawal,
} from './auditor-report.ts';
import type { HandoffSummaryFacts, ReportSummary } from './summary.ts';

// The handoff report (ADR 0010): the auditor's five questions for a PR whose ledger
// has no merge entry, answered at the ledger's current head, the latest collection
// entry's. The same honesty rule holds: each answer is stated with its provenance, or
// none or unknown with the reason. It states the facts the approval flags rest on and
// names no flag: the flags are raised at merge, in the auditor report.

export const handoffQuestionKeys = ['underReview', 'required', 'evidenceAtHead', 'approvals', 'unresolved'] as const;
export type HandoffQuestionKey = (typeof handoffQuestionKeys)[number];

/** 1. What is under review, at which head? */
export type UnderReviewFacts = {
  /** The current head: the PR's head SHA as the latest collection entry's run read it. */
  readonly head: string;
  /** That collection entry: when its run read the PR. */
  readonly readBy: { readonly run: string; readonly start: string; readonly end: string; readonly ref: EntryRef };
  /** The head's commit, or null when it isn't recorded: then nothing is assessed at it (ADR 0010, 2026-10-15 amendment). */
  readonly commit: { readonly tree: string; readonly at: SourceTime; readonly verification: CommitVerification; readonly ref: EntryRef } | null;
  /** Every revision recorded, in recording order. */
  readonly revisions: readonly { readonly sha: string; readonly tree: string; readonly at: SourceTime; readonly verification: CommitVerification; readonly ref: EntryRef }[];
  /** The paths the head changes against its merge base, or null when no list is recorded for it. */
  readonly changedPaths: { readonly paths: readonly string[]; readonly complete: boolean; readonly ref: EntryRef } | null;
};

/** One obligation in force at the head: its latest assessment there, the evidence offered for it, and its sufficiency judgments. */
export type ObligationAtHead = ObligationState & {
  readonly assessment: EntryRef;
  readonly evidence: readonly OfferedEvidence[];
  readonly judgments: readonly JudgmentFacts[];
};

/** 3. What evidence is there for this head? */
export type EvidenceAtHeadFacts = {
  readonly head: string;
  readonly obligations: readonly ObligationAtHead[];
  /** Each piece of evidence, with its time as its source gives it, so the brief can say when a commit first appears (ADR 0015, 2026-10-20 amendment). */
  readonly evidence: readonly (EvidenceAtApprovalFacts['evidence'][number] & { readonly at: SourceTime })[];
  readonly checks: EvidenceAtApprovalFacts['checks'];
  readonly claimsWithoutObligation: EvidenceAtApprovalFacts['claimsWithoutObligation'];
};

/** 4. Who has approved so far, and at which head? Every approval recorded. */
export type HandoffApprovalsFacts = Omit<ApprovalsFacts, 'approvals'> & {
  readonly approvals: readonly (Omit<ApprovalsFacts['approvals'][number], 'stands' | 'notStandingBecause' | 'withdrawnAfterMerge'> & {
    /** Whether it still stands: before any merge, any dismissal or replacing review recorded withdraws it (ADR 0005). */
    readonly stands: boolean;
    readonly notStandingBecause: Withdrawal | null;
    /**
     * It stands, and it approved the current head: it names the head, and that commit is established as present before
     * it. `unknown` with the head, or when it names the head and the commit isn't established (ADR 0010, 2026-10-19 amendment).
     */
    readonly forHead: Fact<'yes' | 'no'>;
  })[];
  /** Every review recorded, of any state, in recording order: for the brief's timeline and its standing requests for changes (ADR 0015). */
  readonly reviews: readonly HandoffReview[];
};

/**
 * One review as recorded. The reviewer's human and AI facts are values only, as recorded before the review: an
 * approver's reasons are in `approvals`, and the full report's Markdown doesn't render this list (ADR 0015).
 */
export type HandoffReview = {
  readonly review: string;
  readonly ref: EntryRef;
  /** Null when the platform reports no account. */
  readonly actor: string | null;
  readonly reviewer: { readonly human: Fact<'yes' | 'no'>['value']; readonly ai: Fact<'yes' | 'no'>['value'] } | null;
  readonly state: ReviewState;
  /** The commit the platform names for the review; null for a dismissal. */
  readonly commit: string | null;
  readonly at: SourceTime;
  /** For a dismissal: the review it withdrew, and who dismissed it. Otherwise null. */
  readonly dismisses: string | null;
  readonly dismissedBy: string | null;
  /**
   * For an approval or a request for changes: whether it still stands. Before any merge, a dismissal of it, or a later
   * review by its reviewer that approves or requests changes, withdraws it (ADR 0005). Null for any other state.
   */
  readonly standing: { readonly stands: boolean; readonly notStandingBecause: Withdrawal | null } | null;
};

/**
 * 5. What is unresolved now, and who accepted that risk? Each obligation in force at the head, and every retraction
 * recorded (ADR 0010, 2026-10-19 amendment, #107).
 */
export type HandoffUnresolvedFacts = {
  readonly head: string;
  readonly splits: UnresolvedFacts['splits'];
  readonly obligations: readonly (ObligationState & {
    readonly assessment: EntryRef;
    readonly unresolved: readonly DimensionName[];
    /** Every risk acceptance recorded that no correction retracted, in recording order (ADR 0010, 2026-10-20 amendment). Empty: nobody accepted it. */
    readonly riskAccepted: UnresolvedFacts['obligations'][number]['riskAccepted'];
    /** Every risk acceptance recorded that a correction retracted, in recording order (#107). */
    readonly riskRetracted: UnresolvedFacts['obligations'][number]['riskRetracted'];
  })[];
  /** Every retraction recorded, in recording order: everything recorded counts at the head. */
  readonly retractions: readonly HeadRetraction[];
};

/** A retraction recorded, and the item it retracts. */
export type HeadRetraction = RecordedRetraction & { readonly retracts: string };

/**
 * The facts the approval flags rest on, at the head, with no flag named (ADR 0010). Each is `unknown` with the
 * head. `standing` lists the approvals that stand for the head. One whose standing for the head is `unknown` counts
 * toward none: a fact it could change reads `unknown`, and each fact names it (2026-10-19 amendment).
 */
export type HeadFacts = {
  readonly standing: { readonly reviews: readonly string[] | 'unknown'; readonly why: string; readonly support: readonly EntryRef[] };
  /** Whether any approval standing for the head is from an actor whose human fact is yes and who is independent. */
  readonly independentHuman: Fact<'yes' | 'no'>;
  /** Whether every approval standing for the head is from an actor whose AI fact is yes. `no` when none stands. */
  readonly allAi: Fact<'yes' | 'no'>;
  /** Whether any obligation in force at the head is short of resolved on any dimension, `unknown` included. */
  readonly obligationsShort: Fact<'yes' | 'no'>;
};

export const handoffNoticeIds = ['before-merge', 'not-audit-grade', 'governed-inputs-operator-supplied', 'trust-rules-tenant-statement', 'ci-config-tenant-statement', 'unreached-sources'] as const;
export type HandoffNotice = { readonly id: (typeof handoffNoticeIds)[number]; readonly why: string; readonly support: readonly EntryRef[] };

/** Which handoff answers a gap can leave incomplete (ADR 0009, ADR 0010). A `merge` gap refuses the report, so it lists none. */
export const handoffGapQuestions: { readonly [K in Affects['kind']]: readonly HandoffQuestionKey[] } = {
  pr: handoffQuestionKeys,
  commit: handoffQuestionKeys,
  merge: [],
  // Question 1 states the head's paths, and question 3 whether each repo-workflow run's change edits CI config.
  'changed-paths': ['underReview', 'required', 'evidenceAtHead', 'unresolved'],
  reviews: ['approvals'],
  participants: ['approvals'],
  evidence: ['evidenceAtHead', 'unresolved'],
};

export type HandoffReport = {
  readonly change: ChangeId;
  readonly tenant: string;
  readonly mode: 'shadow';
  readonly ledgerHead: EntryRef;
  readonly notices: readonly HandoffNotice[];
  /** Question 2's policies, whatever its status. */
  readonly policies: readonly PolicyFacts[];
  readonly answers: {
    readonly underReview: Answer<UnderReviewFacts>;
    readonly required: Answer<RequiredFacts>;
    readonly evidenceAtHead: Answer<EvidenceAtHeadFacts>;
    readonly approvals: Answer<HandoffApprovalsFacts>;
    readonly unresolved: Answer<HandoffUnresolvedFacts>;
  };
  /** Question 4 ends with these. */
  readonly headFacts: HeadFacts;
  readonly gaps: { readonly [Q in HandoffQuestionKey]: readonly GapFacts[] };
  /** Rendered first: computed from the fields above alone, it adds no fact (ADR 0014). */
  readonly summary: ReportSummary<HandoffSummaryFacts>;
};

/** Answers the five questions at the current head, from a ledger with no merge entry. Throws for a merged ledger, or one whose merge can't be established. */
export { computeHandoffReport as handoffReport } from './handoff.ts';

/** Renders the handoff report as Markdown. Every answer, fact, and reason in the report appears in it, and no flag is named. */
export { renderHandoffReport } from './render-handoff.ts';
