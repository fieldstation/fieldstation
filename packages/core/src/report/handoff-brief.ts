import type { ChangeId, Run, SourceTime } from '../input/collected.ts';
import type { RanOn } from '../ledger/ran-on.ts';
import type { DimensionName, EntryRef, Fact, Withdrawal } from './auditor-report.ts';
import type { HandoffQuestionKey, HandoffReport, HandoffReview } from './handoff-report.ts';
import type { SummaryAct, SummaryConditionId, SummaryShortfall } from './summary.ts';

// The handoff brief (ADR 0015): a short view of the handoff report for the person deciding
// whether to approve. It is computed from the structured handoff report alone, so it adds
// no fact. Its attention items are a closed list in a fixed order, set by the ADR, not a
// ranking of one PR's facts, and nothing in it says what to do. It names actors by
// pseudonym: the renderer is given the logins.

/** ADR 0015's attention list, in its fixed order. */
export const attentionIds = [
  'head-unknown',
  'unread-sources',
  'no-approval-for-head',
  'no-independent-person',
  'all-ai',
  'changes-requested',
  'failure-on-head',
  'ci-config-edit',
  'requirement-unresolved',
  'acts-not-independent',
] as const;
export type AttentionId = (typeof attentionIds)[number];

/** A commit's first appearance: the earliest evidence whose run names it, with a time on GitHub's clock. */
export type FirstSeen = { readonly evidence: string; readonly at: SourceTime; readonly ref: EntryRef };

/** An outcome as a check reports it: a status's `pending` is its own, never counted as passing. */
export type CheckOutcome = 'success' | 'failure' | 'pending' | 'other';

/**
 * One check on one commit: the attempts whose runs name that commit, grouped as the platform groups them (a check
 * run's suite and name, a status's context and commit), in source-time order. An item with no such key is a check of
 * its own. `latest` is the last attempt's outcome; `failed` is whether any attempt reported failure.
 */
export type CheckOnCommit = {
  readonly name: string;
  readonly source: Run['source'];
  /** How its runs name the commit: ran on it, on a merge of it into the base, or posted to it. */
  readonly ranOn: Exclude<RanOn['basis'], 'unknown' | 'mismatch-stated'>;
  /** For a commit status: the account that posted it, and whether that is the PR's author. Null otherwise. */
  readonly poster: { readonly actor: string | null; readonly isAuthor: 'yes' | 'no' | 'unknown' } | null;
  readonly attempts: readonly {
    readonly evidence: string;
    readonly ref: EntryRef;
    readonly outcome: CheckOutcome;
    readonly at: SourceTime;
    /** The correction that retracted it, and who made it. It still reported what it reported. */
    readonly retracted: { readonly correction: string; readonly actor: string } | null;
  }[];
  readonly latest: CheckOutcome;
  readonly failed: boolean;
};

/** An approval as the brief's items name it: the commit GitHub names, and when that commit first appears. */
export type BriefApproval = {
  readonly review: string;
  readonly ref: EntryRef;
  readonly actor: string | null;
  readonly commit: string;
  readonly at: SourceTime;
  readonly stands: boolean;
  readonly notStandingBecause: Withdrawal | null;
  readonly forHead: Fact<'yes' | 'no'>['value'];
  readonly firstSeen: FirstSeen | null;
};

type FactValue = Fact<'yes' | 'no'>['value'];

/** Each item that holds, with what it concerns. */
export type AttentionItem =
  /** The head is unknown (null), or its commit isn't recorded. */
  | { readonly id: 'head-unknown'; readonly head: string | null }
  | { readonly id: 'unread-sources'; readonly gaps: readonly { readonly run: string; readonly request: string; readonly questions: readonly HandoffQuestionKey[]; readonly ref: EntryRef }[] }
  /** No approval stands for the head. Every approval recorded is listed; one whose standing for the head is `unknown` makes the item say so. */
  | { readonly id: 'no-approval-for-head'; readonly approvals: readonly BriefApproval[] }
  /**
   * No approval that stands or may stand for the head is from an actor known to be a person independent of the
   * author and of the prompters. `canTell` is false when every such approver's human fact and independence are unknown.
   */
  | {
      readonly id: 'no-independent-person';
      readonly approvers: readonly {
        readonly review: string;
        readonly actor: string | null;
        readonly forHead: FactValue;
        readonly human: FactValue;
        readonly ai: FactValue;
        readonly independence: Fact<'independent' | 'not-independent'>['value'];
        readonly isAuthor: boolean;
        readonly isPrompter: boolean;
      }[];
      readonly canTell: boolean;
    }
  | { readonly id: 'all-ai'; readonly approvals: readonly { readonly review: string; readonly actor: string | null }[] }
  /** A reviewer's latest review that approves or requests changes requests them, and nothing dismissed it, on any commit. */
  | { readonly id: 'changes-requested'; readonly reviews: readonly { readonly review: string; readonly ref: EntryRef; readonly actor: string | null; readonly commit: string | null; readonly at: SourceTime }[] }
  /** Each check on the head that reported failure at least once, including one that later reported success. */
  | { readonly id: 'failure-on-head'; readonly checks: readonly CheckOnCommit[] }
  /** Evidence on the head whose change edits its CI config, or for which that is `unknown`. */
  | { readonly id: 'ci-config-edit'; readonly evidence: readonly { readonly evidence: string; readonly value: 'edits-ci-config' | 'unknown'; readonly paths: readonly string[] }[] }
  | { readonly id: 'requirement-unresolved'; readonly obligations: readonly { readonly obligation: string; readonly unresolved: readonly DimensionName[] }[] }
  /** A risk acceptance, authorization, judgment, or split by an actor who isn't independent, as the summary states it. */
  | { readonly id: 'acts-not-independent'; readonly actors: readonly { readonly actor: string; readonly acts: readonly BriefAct[] }[] };

export type BriefAct = Extract<SummaryAct, { readonly kind: 'risk-acceptance' | 'authorization' | 'judgment' | 'split' }>;

export type TimelineEvent =
  | { readonly kind: 'commit'; readonly sha: string; readonly firstSeen: FirstSeen; readonly checks: readonly CheckOnCommit[] }
  | {
      readonly kind: 'review';
      readonly review: HandoffReview;
      /**
       * For a review naming a commit: whether evidence on GitHub's clock shows that commit strictly before the review,
       * the rule an approval's commit presence uses (ADR 0005, 2026-10-19 amendment). Null for a dismissal.
       */
      readonly commitSeenBefore: boolean | null;
    };

export type HandoffTimeline = {
  /** In order on GitHub's clock, to the second; recording order breaks a tie. */
  readonly events: readonly TimelineEvent[];
  /** Commits with no evidence on GitHub's clock, in recording order, with the time their author's clock reports. */
  readonly unseen: readonly { readonly sha: string; readonly at: SourceTime }[];
  /** Reviews with no time on GitHub's clock, in recording order: nothing places them in the timeline. */
  readonly unplaced: readonly HandoffReview[];
};

/** One unknown, once. `item` is the attention item that states it, when one does (ADR 0015, 2026-10-20 amendment). */
export type NotKnown =
  | { readonly kind: 'head'; readonly head: string | null; readonly item: 'head-unknown' }
  | { readonly kind: 'answer'; readonly question: HandoffQuestionKey; readonly reason: string }
  | { readonly kind: 'condition'; readonly condition: SummaryConditionId; readonly because: readonly SummaryShortfall[] }
  | { readonly kind: 'head-fact'; readonly fact: 'standing' | 'independentHuman' | 'allAi' | 'obligationsShort'; readonly why: string }
  | { readonly kind: 'approval-for-head'; readonly review: string; readonly actor: string | null; readonly why: string; readonly item: 'no-approval-for-head' | null }
  /** `whys` holds each unknown fact's own reason, as question 4 states it. */
  | {
      readonly kind: 'approver-fact';
      readonly review: string;
      readonly actor: string | null;
      readonly facts: readonly ('human' | 'ai' | 'independence')[];
      readonly whys: { readonly [F in 'human' | 'ai' | 'independence']?: string };
      readonly item: 'no-independent-person' | null;
    }
  | { readonly kind: 'policy'; readonly policy: string; readonly why: string }
  | { readonly kind: 'ci-config-edit'; readonly evidence: string; readonly why: string; readonly item: 'ci-config-edit' }
  | { readonly kind: 'status-poster'; readonly evidence: string; readonly why: string }
  | { readonly kind: 'evidence-revision'; readonly evidence: string; readonly obligation: string }
  | { readonly kind: 'act-independence'; readonly actor: string; readonly act: string };

export type BriefRequired =
  | {
      readonly status: 'stated';
      readonly obligations: readonly {
        readonly obligation: string;
        readonly source: { readonly system: string; readonly key: string; readonly part: string };
        readonly policy: string | null;
        /** The dimensions short of resolved at the head, or `unknown` when question 5 states nothing. */
        readonly unresolved: readonly DimensionName[] | 'unknown';
      }[];
      readonly linkGap: string;
    }
  | { readonly status: 'none' | 'unknown'; readonly reason: string; readonly policies: readonly { readonly id: string; readonly applies: Fact<'applies' | 'does-not-apply'>['value'] }[]; readonly linkGap: string };

export type HandoffBrief = {
  readonly change: ChangeId;
  readonly ledgerHead: EntryRef;
  /** The latest run that read the PR, and when it ended, on Pilotbook's clock. Null when question 1 isn't stated. */
  readonly read: { readonly run: string; readonly end: string } | null;
  /** The head, or null when it isn't known. */
  readonly head: string | null;
  /** The items that hold, in the list's order. */
  readonly attention: readonly AttentionItem[];
  /** Each check on the head, or why there is no list: the head isn't assessed, or question 3 is unknown. */
  readonly ci: { readonly status: 'stated'; readonly head: string; readonly checks: readonly CheckOnCommit[] } | { readonly status: 'unknown'; readonly reason: string };
  readonly timeline: HandoffTimeline;
  readonly notKnown: readonly NotKnown[];
  readonly required: BriefRequired;
  /** The report's notices, by ID, for the closing line. */
  readonly notices: readonly HandoffReport['notices'][number]['id'][];
};

/** The brief for a handoff report, from its structured form alone (ADR 0015). */
export { computeHandoffBrief as handoffBrief } from './brief.ts';
export { renderHandoffBrief, type BriefName, type BriefNames } from './render-brief.ts';
