import type { OperatorAttestation } from '../attestation/signature.ts';
import type { Claim, EvidenceBasis, EvidenceDimensions, ObligationAuthority, Provenance, RevisionApplicability } from '../evidence/dimensions.ts';
import type { SummaryLabel } from '../evidence/summary-label.ts';
import type { Affects, ChangeId, CommitVerification, EvidenceItem, LandedRelation, MergeMethod, ReviewState, Run, RunBy, SourceTime, Unreached } from '../input/collected.ts';
import type { Ledger } from '../ledger/ledger.ts';
import type { SufficiencyCondition } from '../ledger/derive.ts';
import type { RanOn } from '../ledger/ran-on.ts';
import type { TrustCondition } from '../ledger/trust.ts';
import type { AuditorSummaryFacts, ReportSummary } from './summary.ts';

// The auditor report: the five auditor questions (AGENTS.md), answered from the
// ledger alone. This structured form is the contract that fixture tests check;
// the Markdown is rendered from it and adds nothing. Both go in the auditor
// export (ADR 0003).

/** A ledger entry, by position and hash. Every stated fact points at the entries behind it. */
export type EntryRef = { readonly seq: number; readonly hash: string };

/** A collected item (by its ID, e.g. `ev-1`) and the ledger entry that records it. */
export type ItemRef = { readonly id: string; readonly ref: EntryRef };

/** A piece of evidence with its outcome and run, so a list of them can be written as counts per outcome (R4). */
export type OutcomeRef = ItemRef & { readonly outcome: EvidenceItem['outcome']; readonly run: Run };

/**
 * One fact with its value, why it has that value (the basis when known, the
 * reason when `unknown`), and the entries behind it. `why` is never empty.
 */
export type Fact<T extends string> = {
  readonly value: T | 'unknown';
  readonly why: string;
  readonly support: readonly EntryRef[];
};

/** An answer is stated with its provenance, or explicitly `unknown` or `none` with the reason. */
export type Answer<Facts> =
  | { readonly status: 'stated'; readonly facts: Facts; readonly provenance: readonly EntryRef[] }
  | { readonly status: 'unknown' | 'none'; readonly reason: string; readonly provenance: readonly EntryRef[] };

export const questionKeys = ['changed', 'required', 'evidenceAtApproval', 'approvals', 'unresolved'] as const;
export type QuestionKey = (typeof questionKeys)[number];

/** 1. What changed, at which revision? */
export type ChangedFacts = {
  readonly revisions: readonly { readonly sha: string; readonly tree: string; readonly at: SourceTime; readonly verification: CommitVerification; readonly ref: EntryRef }[];
  /** The revision merged: the PR head at merge. */
  readonly mergedHead: string;
  readonly mergedBy: string;
  readonly mergedAt: SourceTime;
  /** The commit that landed. Always reported, whatever the method. */
  readonly landed: {
    readonly sha: string;
    readonly method: MergeMethod;
    readonly relation: LandedRelation;
    /**
     * Whether a standing approval is for the landed commit itself (ADR 0005, 2026-10-19 amendment): `yes` when one
     * names it and that commit is established as present before it, `unknown` when approvals name it but none is
     * established, `no` otherwise. `approvals` are the ones that make it `yes`, or `unknown`; none when `no`.
     */
    readonly approved: Fact<'yes' | 'no'> & { readonly approvals: readonly ItemRef[] };
    /**
     * Evidence that ran on the landed commit itself: what existed at merge (the
     * merge's latest snapshot), and the rest, after the merge or with timing
     * unknown against it (ADR 0008).
     */
    readonly evidenceRanOn: { readonly atMerge: readonly OutcomeRef[]; readonly notAtMerge: readonly OutcomeRef[] };
    /**
     * Commit statuses whose posters state the landed commit, split the same way. The poster's statement
     * doesn't establish that a status ran on it, so they are never in `evidenceRanOn` (ADR 0007, 2026-10-15 amendment).
     */
    readonly posterStatedOn: { readonly atMerge: readonly OutcomeRef[]; readonly notAtMerge: readonly OutcomeRef[] };
    readonly ref: EntryRef;
  };
};

/**
 * Who made an act the reports state rather than gate: a retraction, a risk acceptance, or a split (ADR 0011). Their
 * human and AI facts as recorded before the act, and their independence computed as for approvals: from the
 * participants recorded before the act (ADR 0003, Actors; ADR 0006).
 */
export type ActorFacts = {
  readonly human: Fact<'yes' | 'no'>;
  readonly ai: Fact<'yes' | 'no'>;
  readonly independence: Fact<'independent' | 'not-independent'>;
  /** Independence from every participant in the ledger, when it differs from the value before the act. It doesn't change what the act states (ADR 0006). */
  readonly laterIndependence: Fact<'independent' | 'not-independent'> | null;
};

/**
 * Who ran the operator command that recorded an act, as the operator declared it (ADR 0011, 2026-10-20 amendment):
 * `unknown` for an act recorded before the declaration existed. The operator's statement, which Pilotbook doesn't
 * establish. The reports state it beside the actor's facts, and neither changes the other. Null for an item no
 * operator step recorded, which declares nothing.
 */
export type RunByFacts = RunBy | 'unknown';

/** A retraction of an earlier item: who made it, with their facts and the declaration, when, and why (ADR 0006: a reason is required). */
export type Retraction = {
  readonly id: string;
  readonly ref: EntryRef;
  readonly actor: string;
  readonly actorFacts: ActorFacts;
  readonly runBy: RunByFacts | null;
  readonly at: SourceTime;
  readonly reason: string;
};

/**
 * Any recorded retraction, as question 5 lists them all (#107). `actor` and `actorFacts` are null only for one
 * core derived when a run saw a claim in a governed place changed or gone, which is no one's act (ADR 0016).
 */
export type RecordedRetraction = Omit<Retraction, 'actor' | 'actorFacts'> & { readonly actor: string | null; readonly actorFacts: ActorFacts | null };

/** An obligation's risk accepted: by whom, with their facts and the declaration, for what scope, and why. */
export type RiskAcceptance = {
  readonly id: string;
  readonly actor: string;
  readonly actorFacts: ActorFacts;
  readonly runBy: RunByFacts | null;
  readonly scope: string;
  readonly reason: string;
  readonly ref: EntryRef;
  /** Optional boundary-verified SSH attestation metadata, when signed. */
  readonly attestation?: OperatorAttestation;
};

/** A risk acceptance the state holds as retracted, and the correction that retracted it (#107). */
export type RetractedRiskAcceptance = RiskAcceptance & { readonly retractedBy: string };

/**
 * Why an authorization doesn't establish authority at merge (ADR 0006,
 * Authorization; ADR 0008: it must exist before the merge, and a retraction counts
 * only if it does too). An authorization meeting every condition has none of these.
 * Through the operator route, it must also be declared run by a person (ADR 0011, 2026-10-20 amendment).
 */
export const authorizationConditions = [
  'not-before-merge',
  'retracted',
  'no-governed-rule',
  'other-content',
  'authorizer-not-human',
  'authorizer-lacks-role',
  'authorizer-not-independent',
  'run-by-not-person',
] as const;
export type AuthorizationCondition = (typeof authorizationConditions)[number];

type Source = { readonly system: string; readonly key: string; readonly part: string; readonly contentHash: string };

/** How a ticket came to apply: the link, and its removal if any (the obligations still apply). */
export type LinkFacts = { readonly id: string; readonly ref: EntryRef; readonly via: string; readonly actor: string | null; readonly at: SourceTime; readonly removed: Retraction | null };

/** 2. What was required, and who set the requirement? One entry per obligation in the merge's latest snapshot (ADR 0006, ADR 0008). */
export type RequiredFacts = {
  readonly obligations: readonly {
    readonly id: string;
    readonly ref: EntryRef;
    readonly source: Source;
    readonly authority: Fact<Exclude<ObligationAuthority, 'unknown'>>;
    /** The actor who authorized it, or null when nobody is recorded. */
    readonly authorizer: string | null;
    /** How its ticket came to apply, and the link's removal if any (the obligation still applies). Null for a part, which applies through its parent. */
    readonly linked: LinkFacts | null;
    /** The earlier versions of this criterion it replaced, newest first. */
    readonly supersedes: readonly { readonly id: string; readonly ref: EntryRef; readonly contentHash: string }[];
    /** For a policy's obligation: the policy, its version, and the match that created this version (ADR 0006, Policies). Otherwise null. */
    readonly policy: { readonly id: string; readonly version: string; readonly match: ItemRef } | null;
    /** For a part of a split criterion: the version it splits. */
    readonly partOf: { readonly id: string; readonly ref: EntryRef; readonly source: Source; readonly linked: LinkFacts | null } | null;
    /** For a part: who split the criterion, with their facts and the declaration (ADR 0011). Null otherwise. */
    readonly splitBy: { readonly actor: string; readonly actorFacts: ActorFacts; readonly runBy: RunByFacts | null } | null;
    /** Every authorization of any version of this criterion (of this part, for a part), with the conditions it doesn't meet. */
    readonly authorizations: readonly {
      readonly id: string;
      readonly ref: EntryRef;
      readonly actor: string;
      readonly via: string;
      /** The version it names. */
      readonly obligation: string;
      readonly unmet: readonly AuthorizationCondition[];
      readonly why: string;
      readonly independence: Fact<'independent' | 'not-independent'>;
      /** Through the operator route, who ran the command, as declared; null for one from a collection run. */
      readonly runBy: RunByFacts | null;
    }[];
  }[];
  /** Stated in every report: the author chooses which tickets to link (ADR 0006). */
  readonly linkGap: string;
};

/**
 * Question 2's policies (ADR 0006, Policies, and its 2026-10-15 amendment): each policy in force at merge, and
 * each withdrawn before it whose obligation still applies. `applies` when its obligation is in the state at
 * merge; `does-not-apply` when every head recorded up to the merged one has a complete list of changed paths and
 * none matched; otherwise `unknown`. Listed whatever question 2's status.
 */
export type PolicyFacts = {
  readonly id: string;
  /** The version in force at merge, or for a withdrawn policy the version its latest obligation came from. */
  readonly version: string;
  readonly applies: Fact<'applies' | 'does-not-apply'>;
  /** The matches of any version on heads up to the merged one, in recording order. */
  readonly matched: readonly { readonly id: string; readonly ref: EntryRef; readonly revision: string; readonly paths: readonly string[] }[];
  /** The governance entry in force at merge, when it no longer holds the policy; otherwise null. */
  readonly withdrawn: { readonly ref: EntryRef } | null;
};

/** One obligation's derived evidence state. The label is derived for display (ADR 0004). */
export type ObligationState = {
  readonly obligation: string;
  readonly dimensions: EvidenceDimensions;
  readonly label: SummaryLabel;
};

/**
 * For evidence from a repo workflow, or covered by a governed CI-config entry: whether the change it ran on edits
 * its CI config, against the merge base (ADR 0007, 2026-10-14 and 2026-10-15 amendments). `revision` is the commit
 * whose changed paths were read, or null when the commit it ran on isn't established; `paths` are the CI-config
 * paths changed; `entries` are the IDs of the recorded entries that cover it, whose globs were read.
 */
export type CiConfigEdit = Fact<'edits-ci-config' | 'no-ci-config-edit'> & { readonly revision: string | null; readonly paths: readonly string[]; readonly entries: readonly string[] };

/**
 * Who posted a commit status, and whether that is the PR's author, as recorded (ADR 0007, 2026-10-15 amendment).
 * No flag or dimension rests on it: a status's provenance is `claimed` whoever posted it.
 */
export type PosterFacts = {
  /** The posting account, or null when the platform reports none. */
  readonly actor: string | null;
  /** `unknown` when there is no poster account, or no PR author account to compare with. */
  readonly isAuthor: 'yes' | 'no' | 'unknown';
  readonly why: string;
  readonly support: readonly EntryRef[];
};

/** One piece of evidence offered for an obligation, with its own values at a snapshot's commit (ADR 0007, Which evidence counts). */
export type OfferedEvidence = {
  readonly id: string;
  readonly ref: EntryRef;
  readonly outcome: 'success' | 'failure' | 'other';
  readonly basis: EvidenceBasis;
  readonly provenance: Provenance;
  readonly revision: RevisionApplicability;
  /** The trust rule its basis rests on, when it is an approved trusted check result; otherwise null. */
  readonly trustRule: string | null;
  /** When it isn't an approved trusted check result: the trust conditions its own entry misses, and why. Null when it is. */
  readonly notTrusted: { readonly unmet: readonly TrustCondition[]; readonly why: string } | null;
  /** Not established as on another commit, or every item when none is. Only a current item's outcome counts toward the claim. */
  readonly current: boolean;
  /** In the set the obligation's basis, provenance, and revision describe, as the ledger records it. */
  readonly inSet: boolean;
  /** The links that offer it by naming another attempt of its check, and that attempt (ADR 0007, 2026-10-15 amendment, reruns). */
  readonly through: readonly { readonly link: string; readonly linkRef: EntryRef; readonly attempt: string }[];
};

/**
 * One sufficiency judgment of any version of the criterion, checked at a snapshot's commit with the facts
 * recorded before the approval or the merge (ADR 0007, Sufficiency). Only one that counts can set sufficiency.
 */
export type JudgmentFacts = {
  readonly id: string;
  readonly ref: EntryRef;
  readonly actor: string;
  readonly value: 'human-confirmed-in-scope' | 'needs-review' | 'insufficient';
  /** The version and the commit it judged. */
  readonly obligation: string;
  readonly revision: string;
  readonly scope: string;
  readonly reason: string;
  /** The governed sufficiency rule matched when it was recorded, or null. */
  readonly rule: string | null;
  /** The evidence it names, by ID. */
  readonly evidence: readonly string[];
  readonly coversWholeCriterion: boolean;
  /** For a confirmation: the judge's independence, unknown with the reason when not established. Null otherwise. */
  readonly independence: Fact<'independent' | 'not-independent'> | null;
  /** Who ran the command that recorded it, as declared (ADR 0011, 2026-10-20 amendment). */
  readonly runBy: RunByFacts | null;
  /** Optional boundary-verified SSH attestation metadata, when signed. */
  readonly attestation?: OperatorAttestation;
  /** It meets every condition that applies to it. */
  readonly counts: boolean;
  /** It is the latest that counts, so it sets the obligation's sufficiency. */
  readonly sets: boolean;
  readonly unmet: readonly SufficiencyCondition[];
  /** Why it counts or doesn't, condition by condition. */
  readonly why: string;
};

export type Snapshot = {
  /** Items that existed before the approval by the strict timing rule (ADR 0003, Time). */
  readonly existed: readonly ItemRef[];
  /** Items whose order relative to the approval can't be established. Never counted as available. */
  readonly timingUnknown: readonly ItemRef[];
  /**
   * Each obligation's state, the evidence offered for it with each item's own values, so an item the set didn't
   * pick is still visible, and the sufficiency judgments in scope with the conditions each doesn't meet.
   */
  readonly obligations: readonly (ObligationState & { readonly evidence: readonly OfferedEvidence[]; readonly judgments: readonly JudgmentFacts[] })[];
};

/** Where one claim, piece of evidence, or human judgment stands relative to one approval. */
export type Timing = 'existed' | 'timing-unknown' | 'after';

export type ItemTiming = {
  readonly id: string;
  readonly ref: EntryRef;
  readonly timing: Timing;
  /** Collected in a later run than the approval, so it can only appear in a revised snapshot. */
  readonly collectedAfterApproval: boolean;
  /** The correction that later retracted it, if any. The snapshot still shows it as it stood. */
  readonly retractedBy: string | null;
};

/** 3. What evidence existed when it was approved? */
export type EvidenceAtApprovalFacts = {
  readonly skewToleranceSeconds: number;
  /** Every piece of evidence, with every link offering it for an obligation, its own or another attempt's, and any retraction of that link (ADR 0006). */
  readonly evidence: readonly {
    readonly id: string;
    readonly ref: EntryRef;
    readonly name: string;
    readonly outcome: 'success' | 'failure' | 'other';
    /** What it asserts, and all it proves. */
    readonly asserts: string;
    /** How it ran, as the platform reported it. */
    readonly run: Run;
    /** The commit it tested, as far as the platform establishes it (ADR 0007, Where evidence ran). */
    readonly ranOn: RanOn;
    /** For evidence from a repo workflow or covered by a CI-config entry, whether the change edits its CI config; null otherwise. */
    readonly ciConfigEdit: CiConfigEdit | null;
    /** For a commit status, who posted it; null for any other kind. */
    readonly poster: PosterFacts | null;
    /** The correction that retracted this item itself, if any: it then counts for no obligation (ADR 0007, 2026-10-15 amendment, reruns). */
    readonly retracted: Retraction | null;
    readonly links: readonly {
      readonly id: string;
      readonly ref: EntryRef;
      readonly obligation: string;
      readonly via: string;
      readonly actor: string | null;
      /** For a link an operator made, who ran the command, as declared; null for one from a collection run. */
      readonly runBy: RunByFacts | null;
      readonly at: SourceTime;
      readonly retracted: Retraction | null;
      /** When the obligation was split, its parts: evidence linked to a split criterion counts for no part (ADR 0006). */
      readonly splitInto: readonly string[];
      /**
       * When the link names another attempt of this item's check, and so offers this item too: that attempt
       * (ADR 0007, 2026-10-15 amendment, reruns). Null when it names this item.
       */
      readonly attempt: string | null;
    }[];
  }[];
  /**
   * Each check with more than one attempt, its attempts in source-time order: by the times their sources give,
   * then recording order, with times that are unknown last (ADR 0007, 2026-10-15 amendment, reruns).
   */
  readonly checks: readonly { readonly name: string; readonly run: Run; readonly attempts: readonly string[] }[];
  /** Claims that name no obligation: things the PR claims, which it must back, but not requirements (ADR 0006). */
  readonly claimsWithoutObligation: readonly { readonly id: string; readonly ref: EntryRef; readonly actor: string | null; readonly value: Claim; readonly where: string; readonly at: SourceTime }[];
  readonly approvals: readonly {
    readonly review: string;
    readonly ref: EntryRef;
    /** The approval's own timing against the merge. Only one that `existed` can stand at merge (ADR 0008). */
    readonly atMerge: Timing;
    /** As computed when the approval was recorded. Never altered. */
    readonly snapshot: Snapshot;
    /** Recomputed after later collection (`snapshot-revised`), oldest first. */
    readonly revisions: readonly (Snapshot & { readonly ref: EntryRef; readonly collectedAfterApproval: readonly ItemRef[] })[];
    /** Every claim, piece of evidence, link, and human judgment in the ledger, classified against this approval. */
    readonly items: readonly ItemTiming[];
  }[];
};

/** 4. Who approved it, human or AI, and were they independent? */
export type ApprovalsFacts = {
  readonly author: string | null;
  /**
   * Every prompter a governed source establishes, in recording order, or none with the reason.
   * Only a governed source establishes one. `actor` is null when the source names no account.
   */
  readonly prompters: {
    readonly established: readonly { readonly participant: string; readonly actor: string | null; readonly ref: EntryRef }[];
    readonly why: string;
    readonly support: readonly EntryRef[];
  };
  /** Producer-reported participant statements (commit trailers, PR text). Recorded, never establishing. */
  readonly participantClaims: readonly { readonly id: string; readonly role: string; readonly detail: string; readonly ref: EntryRef }[];
  readonly approvals: readonly {
    readonly review: string;
    readonly ref: EntryRef;
    /** Null when the platform reports no account. */
    readonly actor: string | null;
    /** The commit the platform names for the approval. Whether the reviewer saw it is in `commitPresence`. */
    readonly revision: string;
    readonly at: SourceTime;
    readonly commitPresence: CommitPresence;
    readonly human: Fact<'yes' | 'no'>;
    readonly ai: Fact<'yes' | 'no'>;
    /** As recorded with the approval, from the participants recorded by then: the flags use it (ADR 0006, ADR 0008). */
    readonly independence: Fact<'independent' | 'not-independent'>;
    /** The approver's facts as recorded later, when a governance change altered them. They don't change the approval or its flags (ADR 0006). */
    readonly laterFacts: { readonly human: Fact<'yes' | 'no'>; readonly ai: Fact<'yes' | 'no'> } | null;
    /** Independence from every participant in the ledger, when it differs from the value recorded with the approval. It doesn't change the approval or its flags (ADR 0006). */
    readonly laterIndependence: Fact<'independent' | 'not-independent'> | null;
    /** Whether it still stands at merge. */
    readonly stands: boolean;
    readonly notStandingBecause: NotStanding | null;
    /** A dismissal or replacing review established as after the merge: it doesn't withdraw the approval at merge (ADR 0008). */
    readonly withdrawnAfterMerge: Withdrawal | null;
  }[];
};

/**
 * Whether the commit the platform names for an approval is established as present before it (ADR 0005, 2026-10-19
 * amendment): evidence whose run names that commit, with a `platform-recorded` time on the approval's clock strictly
 * earlier than the approval's. It shows the platform had the commit then, not that it was the PR's head. `by` is the
 * earliest such item, null when there is none; `others` counts the rest.
 */
export type CommitPresence = {
  readonly established: boolean;
  readonly by: (ItemRef & { readonly at: SourceTime }) | null;
  readonly others: number;
  readonly why: string;
  readonly support: readonly EntryRef[];
};

export type Withdrawal = { readonly state: 'dismissed' | 'replaced'; readonly by: string };

/**
 * Why an approval doesn't stand at merge, checked in this order (ADR 0003, ADR
 * 0005, ADR 0008): it isn't established as before the merge; a dismissal withdrew
 * it; a later review by the same reviewer replaced it. A withdrawal counts unless
 * it is established as after the merge.
 */
export type NotStanding = Withdrawal | { readonly state: 'not-before-merge'; readonly timing: 'timing-unknown' | 'after' };

export const dimensionNames = ['authority', 'claim', 'basis', 'provenance', 'revision', 'sufficiency'] as const;
export type DimensionName = (typeof dimensionNames)[number];

/**
 * An item the merge's snapshot doesn't hold: its time is after the merge, or its
 * timing against the merge is unknown and no merge snapshot lists it (ADR 0008).
 * Covers claims, evidence, links, human judgments, obligation versions, and reviews.
 */
export type AfterMergeItem = {
  readonly id: string;
  readonly ref: EntryRef;
  readonly kind: 'authorization' | 'claim' | 'evidence' | 'link' | 'sufficiency' | 'risk-accepted' | 'correction' | 'obligation' | 'review';
  readonly at: SourceTime;
  /** Against the merge. `existed` only for an item no readable merge snapshot lists, which takes a ledger with read errors. */
  readonly timing: Timing;
  /** For a correction: the item it retracts, whether the merge's snapshot counted that item (as an existing item or an obligation), and why. */
  readonly retracts: { readonly id: string; readonly countedAtMerge: boolean; readonly reason: string } | null;
  /** For a review: its state. None after the merge stands at merge. */
  readonly reviewState: ReviewState | null;
  /** For evidence: its kind, outcome, run, and the commit it ran on, so the answer can group it (R4). Null for any other kind. */
  readonly evidence: { readonly kind: EvidenceItem['kind']; readonly outcome: EvidenceItem['outcome']; readonly run: Run; readonly ranOn: RanOn } | null;
  /** For a correction or a risk acceptance: who made it, and their facts (ADR 0011). Null for any other kind. */
  readonly actor: string | null;
  readonly actorFacts: ActorFacts | null;
  /** For an operator act: who ran the command, as declared (ADR 0011, 2026-10-20 amendment). Null for any other. */
  readonly runBy: RunByFacts | null;
};

/** A risk acceptance the merge's snapshot doesn't hold. It doesn't make the risk accepted at merge (ADR 0008). */
export type LaterRiskAcceptance = {
  readonly id: string;
  readonly ref: EntryRef;
  readonly actor: string;
  readonly actorFacts: ActorFacts;
  readonly runBy: RunByFacts | null;
  readonly scope: string;
  readonly reason: string;
  readonly at: SourceTime;
  /** Against the merge. `existed` only when no readable merge snapshot lists it, which takes a ledger with read errors. */
  readonly timing: Timing;
  /** Optional boundary-verified SSH attestation metadata, when signed. */
  readonly attestation?: OperatorAttestation;
};

/** 5. What stayed unresolved, and who accepted that risk? Answered from the merge's latest snapshot (ADR 0008). */
export type UnresolvedFacts = {
  /** The items the merge's latest snapshot holds, and the entries behind it. */
  readonly atMerge: {
    readonly merge: EntryRef;
    /** The `snapshot-revised` entries for the merge, oldest first. The last one is the snapshot used. */
    readonly revisedBy: readonly EntryRef[];
    readonly existed: readonly ItemRef[];
    readonly timingUnknown: readonly ItemRef[];
    /** Items that existed before the merge but were collected after it was recorded. */
    readonly collectedAfterMerge: readonly ItemRef[];
  };
  /**
   * Each split criterion and its parts (ADR 0006, Compound criteria). It is resolved only when
   * every part is; *partially addressed* when some parts are resolved and some aren't.
   */
  readonly splits: readonly {
    readonly parent: string;
    readonly ref: EntryRef;
    readonly parts: readonly string[];
    readonly resolved: readonly string[];
    readonly unresolved: readonly string[];
    readonly partiallyAddressed: boolean;
  }[];
  readonly obligations: readonly (ObligationState & {
    readonly atRevision: string;
    readonly unresolved: readonly DimensionName[];
    /**
     * Every risk acceptance that existed at merge and wasn't retracted before it, in recording order. Each one stands,
     * so none is left out for a later one (ADR 0010, 2026-10-20 amendment). Empty: nobody accepted the risk at merge.
     */
    readonly riskAccepted: readonly RiskAcceptance[];
    /** Risk acceptances recorded before the merge and retracted before it, in recording order (#107). */
    readonly riskRetracted: readonly RetractedRiskAcceptance[];
    /** Risk acceptances after the merge, or with timing unknown against it. */
    readonly riskAcceptedAfterMerge: readonly LaterRiskAcceptance[];
    /** The sufficiency judgments the state at merge holds, checked at the head at merge (ADR 0007). */
    readonly judgments: readonly JudgmentFacts[];
  })[];
  /**
   * Each retraction the merge's latest snapshot lists, in recording order: what it retracts, when, why, and who made it,
   * with their facts (ADR 0011). Shown whether or not anyone approved, since question 3 shows evidence only against an
   * approval. With *After the merge*, it lists every retraction once.
   */
  readonly retractions: readonly MergeRetraction[];
  /** Everything after the merge, or with timing unknown against it and in no merge snapshot, in recording order. */
  readonly afterMerge: readonly AfterMergeItem[];
};

/** A retraction the merge's snapshot lists. Only one that `existed` at merge counts there; one with timing unknown doesn't. */
export type MergeRetraction = RecordedRetraction & { readonly retracts: string; readonly timing: 'existed' | 'timing-unknown' };

export const flagIds = [
  'no-independent-human-approval',
  'only-ai-approval',
  'approved-revision-not-merged',
  'approved-while-obligations-unresolved',
] as const;
export type FlagId = (typeof flagIds)[number];

/**
 * A flag from AGENTS.md, never hidden or softened. `undetermined` is for a flag
 * whose inputs are unknown, e.g. only-AI approval when an approver's AI fact is unknown,
 * or an approval naming the merged head when that commit isn't established (ADR 0005).
 */
export type Flag = {
  readonly id: FlagId;
  readonly state: 'raised' | 'undetermined';
  /** The approval it concerns, for per-approval flags; null for flags on the change. */
  readonly review: string | null;
  readonly why: string;
  readonly support: readonly EntryRef[];
};

export const noticeIds = ['not-audit-grade', 'governed-inputs-operator-supplied', 'trust-rules-tenant-statement', 'ci-config-tenant-statement', 'unreached-sources', 'ledger-errors'] as const;
export type Notice = { readonly id: (typeof noticeIds)[number]; readonly why: string; readonly support: readonly EntryRef[] };

/** A source the latest `collection` entry says its run needed and couldn't read (ADR 0009). */
export type GapFacts = Unreached & { readonly run: string; readonly ref: EntryRef };

/**
 * Which answers a gap can leave incomplete, by what the source would have recorded (ADR 0009). Each listed
 * answer shows the gap, and one that would read `none` reads `unknown`.
 */
export const gapQuestions: { readonly [K in Affects['kind']]: readonly QuestionKey[] } = {
  pr: questionKeys,
  // Items that name a commit (its reviews, its changed paths, a merge at it) can't be recorded without it (ADR 0009, amendment 3).
  commit: questionKeys,
  // A merge left out drops the revision merged, the flags at merge, and the state at merge (ADR 0009, amendment 5).
  merge: questionKeys,
  'changed-paths': ['required', 'unresolved'],
  reviews: ['evidenceAtApproval', 'approvals'],
  participants: ['approvals'],
  // Question 1 says which evidence ran on the landed commit.
  evidence: ['changed', 'evidenceAtApproval', 'unresolved'],
};

export type AuditorReport = {
  readonly change: ChangeId;
  readonly tenant: string;
  readonly mode: 'shadow';
  readonly ledgerHead: EntryRef;
  readonly notices: readonly Notice[];
  /** Question 2's policies, whatever its status (ADR 0006, 2026-10-15 amendment). */
  readonly policies: readonly PolicyFacts[];
  readonly answers: {
    readonly changed: Answer<ChangedFacts>;
    readonly required: Answer<RequiredFacts>;
    readonly evidenceAtApproval: Answer<EvidenceAtApprovalFacts>;
    readonly approvals: Answer<ApprovalsFacts>;
    readonly unresolved: Answer<UnresolvedFacts>;
  };
  /** For each question, the gaps that can leave it incomplete: the latest `collection` entry's, by `gapQuestions` (ADR 0009). */
  readonly gaps: { readonly [Q in QuestionKey]: readonly GapFacts[] };
  readonly flags: readonly Flag[];
  /** Rendered first: computed from the fields above alone, it adds no fact (ADR 0014). */
  readonly summary: ReportSummary<AuditorSummaryFacts>;
};

export { sufficiencyConditions, type SufficiencyCondition } from '../ledger/derive.ts';
export { trustConditions, type TrustCondition } from '../ledger/trust.ts';

/** Answers the five auditor questions from the ledger alone. Takes a built ledger or a read result with its errors. Throws for an unmerged PR. */
export { computeAuditorReport as auditorReport } from './compute.ts';

/** Renders the report as Markdown. Every answer, fact, flag, and reason in the report appears in it. */
export { renderAuditorReport } from './render.ts';
