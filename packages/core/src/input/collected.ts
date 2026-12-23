import type { OperatorAttestation } from '../attestation/signature.ts';
import type { ClaimsGrammar, GovernedCheckbox } from '../claims/read.ts';
import type { Claim } from '../evidence/dimensions.ts';

// What the CLI hands core for one PR: the change, the tenant's governed inputs,
// and each collection run and operator action in the order Pilotbook recorded them.
// Core turns this into the ledger (ADR 0003). Nothing here is derived: snapshots,
// actor facts, independence, dimension values, and flags are core's to compute.
// Times are ISO 8601 UTC strings, revisions are full 40-character SHAs, and
// actors are the CLI's pseudonymous IDs (ADR 0003, Actors).

export type ChangeId = {
  readonly host: string;
  readonly owner: string;
  readonly repo: string;
  readonly number: number;
};

/**
 * When something happened according to its source, and on whose clock (ADR 0003, Time). `pilotbook-seen` is
 * when a run saw a claim in a governed place, on Pilotbook's clock: it existed no later than that (ADR 0016,
 * 2026-10-20 amendment). Only core gives it, to the claims it derives; the collected input refuses it.
 */
export type SourceTime =
  | { readonly basis: 'platform-recorded'; readonly clock: 'github' | 'jira'; readonly time: string }
  | { readonly basis: 'pilotbook-recorded'; readonly time: string }
  | { readonly basis: 'pilotbook-seen'; readonly time: string }
  | { readonly basis: 'producer-reported'; readonly time: string }
  | { readonly basis: 'unknown' };

/** A route by which a requirement can be authorized, and who may use it (ADR 0006, Authorization). */
export type AuthorizationRule = {
  readonly id: string;
  /** The route it accepts, e.g. a Jira transition. */
  readonly via: string;
  /** A roster role the authorizer must hold, or null. The authorizer must always be human `yes`. */
  readonly role: string | null;
};

/**
 * Who may confirm that evidence suffices (ADR 0007, Sufficiency). The judge must always be
 * human `yes` and not established as dependent on the change; a rule may also name a role.
 */
export type SufficiencyRule = {
  readonly id: string;
  /** A roster role the judge must hold, or null. */
  readonly role: string | null;
};

/**
 * Makes one app's check trusted (ADR 0007, Evidence basis and trusted checks). Pilotbook can't verify the
 * statement; the report says it is the tenant's. A GitHub Actions workflow in the repo is never trusted.
 */
export type TrustRule = {
  readonly id: string;
  /** The app that produces the check, as the platform names it. */
  readonly app: string;
  /** The check run's name. */
  readonly check: string;
  /** The tenant's statement of why the repository can't instruct the runner. */
  readonly statement: string;
};

/**
 * A tenant policy (ADR 0006, Policies, and its 2026-10-15 amendment): when the paths a head
 * revision changes match its selector, its text becomes an obligation with authority
 * `approved-policy`. The selector reads only changed paths: globs with `*` and `**`.
 */
export type Policy = {
  /** Letters, digits, `.`, `_`, and `-`, so the IDs core derives from it can't collide. */
  readonly id: string;
  readonly version: string;
  readonly selector: { readonly paths: readonly string[] };
  readonly text: string;
};

/**
 * Says the repository configures a CI in these paths, beyond `.github/workflows/` (ADR 0007, 2026-10-15
 * amendment), for the CI-config statement. Pilotbook can't verify it; the report says it is the tenant's.
 */
export type CiConfigEntry = {
  readonly id: string;
  /**
   * The evidence it covers: every GitHub Actions run, or every commit status whose context starts with
   * the prefix, matched literally (contexts hold `/`, `:`, and spaces).
   */
  readonly covers: { readonly source: 'actions' } | { readonly source: 'status'; readonly contextPrefix: string };
  /** Globs with the policy selector's syntax (ADR 0006, 2026-10-15 amendment). */
  readonly paths: readonly string[];
};

/** Where a run may read claims (ADR 0016). Ticket places come with tickets. */
export const claimsPlaces = ['pr-body'] as const;
export type ClaimsPlace = (typeof claimsPlaces)[number];

/**
 * Which places to read claims in, which fixed-text checkboxes count, and the version of Pilotbook's claims
 * table to parse (ADR 0016, The governed claims section).
 */
export type GovernedClaims = {
  readonly places: readonly ClaimsPlace[];
  readonly checkboxes: readonly GovernedCheckbox[];
  readonly grammar: ClaimsGrammar;
};

/**
 * Governed sources for facts that platform data can't establish (ADR 0006,
 * Governed inputs). In shadow mode the operator supplies them; fixtures supply
 * them to show what the record looks like once they exist
 * (packages/cli/fixtures/README.md). The ledger pins them by a hash per section.
 */
export type Governance = {
  /** The tenant's label for this set. */
  readonly version: string;
  /** How the set was approved. Only the operator supplies it until governed change control exists (ADR 0006). */
  readonly approval: 'operator-supplied';
  /** Actors whose human and AI facts, and roles, a governed roster states. */
  readonly roster: readonly { readonly actor: string; readonly human: 'yes' | 'no'; readonly ai: 'yes' | 'no'; readonly roles: readonly string[] }[];
  /** Bot apps on the tenant's governed list of AI apps (AI `yes`). */
  readonly aiApps: readonly string[];
  /** Bot apps on the tenant's governed list of automation that isn't AI (AI `no`). */
  readonly automationApps: readonly string[];
  /** Participant sources whose statements establish a prompter. */
  readonly prompterSources: readonly string[];
  /** Ways a requirement can be authorized, e.g. a Jira transition by a named role. */
  readonly authorizationRules: readonly AuthorizationRule[];
  /** Who may confirm sufficiency (ADR 0007). A confirmation counts only by one in force when it was recorded. */
  readonly sufficiencyRules: readonly SufficiencyRule[];
  /** Tenant policies (ADR 0006). The ledger copies them in full into each `governance` entry. */
  readonly policies: readonly Policy[];
  /** Which apps' checks are trusted (ADR 0007). Evidence is trusted only under a rule in force when it was recorded. */
  readonly trustRules: readonly TrustRule[];
  /** Where the repository configures its CI (ADR 0007). Evidence reads only the entries in force when it was recorded. */
  readonly ciConfig: readonly CiConfigEntry[];
  /** Where to read claims (ADR 0016). With none, no claims are read, and the reports say no place is governed. */
  readonly claims?: GovernedClaims;
};

/** The tenant, and the governed inputs in force when the ledger opens. */
export type Tenant = { readonly id: string; readonly governed: Governance };

export type MergeMethod = 'fast-forward' | 'merge' | 'squash' | 'rebase' | 'unknown';
export type LandedRelation = 'same-commit' | 'patch-equivalent-established' | 'differs-established' | 'unknown';
export type ReviewState = 'approved' | 'changes-requested' | 'commented' | 'dismissed';

export type ActorItem = {
  readonly type: 'actor';
  readonly id: string;
  /** What the platform says the account is. A user account establishes nothing about humanity. */
  readonly account: 'user' | 'bot' | 'unknown';
  /** For a bot account, the app the platform reports; otherwise null. */
  readonly app: string | null;
};

export type ParticipantItem = {
  readonly type: 'participant';
  readonly id: string;
  readonly role: 'author' | 'prompter' | 'co-author';
  /** Null when the source names no account, e.g. a trailer naming a model. */
  readonly actor: string | null;
  /** `platform` for platform data (the PR author); otherwise the name of the source, e.g. `commit-trailer`. */
  readonly source: string;
  readonly detail: string;
  readonly at: SourceTime;
};

/** Strict non-PII slug pattern for GitHub commit signature verification reason codes. */
export const COMMIT_VERIFICATION_REASON_RE = /^[a-z][a-z0-9_-]{0,63}$/;

/**
 * Platform-reported commit signature verification metadata (strictly informational, zero PII).
 * Captures only verification status and a non-PII reason slug — never signer emails,
 * author names, PGP/SSH keys, or raw signature payloads.
 */
export type CommitVerification = {
  readonly verified: boolean | 'unknown';
  readonly reason: string;
};

export const UNKNOWN_COMMIT_VERIFICATION: CommitVerification = Object.freeze({
  verified: 'unknown',
  reason: 'unknown',
});

export type CommitItem = {
  readonly type: 'commit';
  readonly sha: string;
  readonly tree: string;
  readonly parents: readonly string[];
  readonly at: SourceTime;
  /** Optional platform-reported commit signature verification (informational, zero PII). */
  readonly verification?: CommitVerification;
};

/**
 * The paths a head revision changes against its merge base, as one source lists them
 * (ADR 0007, 2026-10-14 amendment). A file a rename moved lists its old path in
 * `previous`. When `complete` is false the list may be cut off (the GitHub API caps
 * how many files it returns), so a path it doesn't list may still have changed.
 */
export type ChangedPathsItem = {
  readonly type: 'changed-paths';
  readonly id: string;
  /** The head revision whose change this lists. */
  readonly revision: string;
  /** The commit the revision is compared against. */
  readonly mergeBase: string;
  /** `platform-api`: the platform's comparison. `git`: the CLI's own diff of the two commits. */
  readonly source: 'platform-api' | 'git';
  readonly complete: boolean;
  readonly paths: readonly { readonly path: string; readonly previous: string | null }[];
  readonly at: SourceTime;
};

/**
 * One version of a criterion (ADR 0006). The content hash is SHA-256 of the
 * criterion's own text, exactly as the source returns it. A criterion from a
 * ticket cites the ticket's link and, from its second version on, the version it
 * supersedes. A part of a split criterion comes from an operator action and cites
 * its parent instead.
 */
export type ObligationItem = {
  readonly type: 'obligation';
  readonly id: string;
  readonly source: { readonly system: string; readonly key: string; readonly part: string; readonly contentHash: string };
  readonly text: string;
  /** The link from the change to the ticket; null for a part, which applies through its parent. */
  readonly link: string | null;
  /** The version this one replaces, or null. */
  readonly supersedes: string | null;
  /** For a part of a split criterion: the version split. Otherwise null. */
  readonly parent: string | null;
  /** For a part: the operator who split the criterion (ADR 0011). Otherwise null. */
  readonly splitBy: string | null;
  readonly at: SourceTime;
};

/**
 * A link, with who made it and how (ADR 0006): from the change to a ticket, whose
 * criteria then apply, or from evidence to an obligation, offering the evidence
 * for it. Retracting a link is a correction with a reason.
 */
export type LinkItem = {
  readonly type: 'link';
  readonly id: string;
  readonly subject:
    | { readonly kind: 'ticket'; readonly system: string; readonly key: string }
    | { readonly kind: 'evidence'; readonly evidence: string; readonly obligation: string };
  /** How it was made, as the source names it: e.g. `pr-body`, `branch-name`, `producer`, `operator`. */
  readonly via: string;
  /** Who made it, or null when the source names nobody. */
  readonly actor: string | null;
  readonly at: SourceTime;
};

export type AuthorizationItem = {
  readonly type: 'authorization';
  readonly id: string;
  readonly obligation: string;
  readonly actor: string;
  /**
   * How it was authorized, matched against the tenant's authorization rules. `operator` is a person's
   * act through the CLI, and only an operator action records it (ADR 0011).
   */
  readonly via: string;
  /** The obligation source's content hash at authorization. */
  readonly contentHash: string;
  readonly at: SourceTime;
};

export type ClaimItem = {
  readonly type: 'claim';
  readonly id: string;
  /** The obligation claimed about, or null for a claim no obligation covers (ADR 0006). */
  readonly obligation: string | null;
  readonly actor: string;
  readonly value: Claim;
  /** Where the claim was made, e.g. `pr-body`. */
  readonly where: string;
  readonly at: SourceTime;
};

/**
 * How a piece of evidence ran, as the platform reports it, with nothing derived:
 * - `actions`: a GitHub Actions run, with its trigger as GitHub names it (`push`, `pull_request`, …), or null when the
 *   collector couldn't find the workflow run that gives it (ADR 0009), and its `head_sha`;
 * - `app-check-run`: a check run another app attached to `sha`;
 * - for both, `suite`: the check suite's ID as the platform reports it, or null when it isn't collected. A rerun's
 *   check runs join the suite of the run they repeat, so core groups attempts by it (ADR 0007, 2026-10-15 amendment, reruns);
 * - `status`: one commit status post, with its context and state as GitHub reports them, on the `sha` its poster gave;
 * - `evidence-bundle`: a local `fieldstation-evidence/1` verification bundle bound to its observed `checked_sha` and build state;
 * - `none`: no platform run, such as an uploaded file.
 */
export type Run =
  | { readonly source: 'actions'; readonly event: string | null; readonly sha: string; readonly suite: string | null }
  | { readonly source: 'app-check-run'; readonly sha: string; readonly suite: string | null }
  | { readonly source: 'status'; readonly context: string; readonly state: StatusState; readonly sha: string }
  | {
      readonly source: 'evidence-bundle';
      readonly sha: string | null;
      readonly buildState: 'known' | 'changed' | 'unverified';
      readonly prHeadServed: boolean | null;
      readonly bundleSchema: 'fieldstation-evidence/1';
    }
  | { readonly source: 'none' };

/**
 * A commit status's state, as GitHub's status API accepts it from any poster, CircleCI included
 * (ADR 0007, 2026-10-15 amendment). Another host's statuses would need their own source and mapping.
 */
export const statusStates = ['success', 'failure', 'error', 'pending'] as const;
export type StatusState = (typeof statusStates)[number];

/** The outcome each state gives: an error isn't ranked below a pass, and a pending status assessed nothing. */
export const statusOutcome: { readonly [S in StatusState]: EvidenceItem['outcome'] } = { success: 'success', failure: 'failure', error: 'failure', pending: 'other' };

export type EvidenceItem = {
  readonly type: 'evidence';
  readonly id: string;
  /** `commit-status` exactly when `run.source` is `status`. */
  readonly kind: 'check-run' | 'artifact' | 'commit-status';
  readonly name: string;
  readonly outcome: 'success' | 'failure' | 'other';
  /** What the evidence itself asserts. It proves no more than this. */
  readonly asserts: string;
  /** How it ran, as the platform reports it. Core places it on a commit from this (ADR 0007, Where evidence ran). */
  readonly run: Run;
  /** Who produced it and how that is known: the platform (the app that created a check run) or the uploader's say-so. */
  readonly producer: { readonly identifiedBy: 'platform' | 'uploader' | 'unknown'; readonly name: string; readonly runner: 'repo-workflow' | 'external' | 'unknown' };
  /** For a commit status, the account that posted it, or null when the platform reports none. Null for any other kind. */
  readonly poster: string | null;
  readonly locator: string;
  readonly contentHash: string;
  readonly at: SourceTime;
  /** Optional boundary-verified SSH attestation metadata (zero raw signatures/PII). */
  readonly attestation?: OperatorAttestation;
};

export type SufficiencyItem = {
  readonly type: 'sufficiency';
  readonly id: string;
  readonly obligation: string;
  readonly actor: string;
  readonly value: 'human-confirmed-in-scope' | 'needs-review' | 'insufficient';
  /** What was judged and under what conditions. It doesn't narrow the criterion (ADR 0007). */
  readonly scope: string;
  readonly revision: string;
  readonly reason: string;
  /** The evidence judged, by ID. A confirmation counts only on those still offered for the criterion. */
  readonly evidence: readonly string[];
  /** Whether the judge states the evidence covers the whole criterion. A confirmation counts only if so. */
  readonly coversWholeCriterion: boolean;
  readonly at: SourceTime;
  /** Optional boundary-verified SSH attestation metadata (zero raw signatures/PII). */
  readonly attestation?: OperatorAttestation;
};

export type ReviewItem = {
  readonly type: 'review';
  readonly id: string;
  /** Null when the platform reports no account (a deleted user). */
  readonly reviewer: string | null;
  readonly state: ReviewState;
  /** The commit the platform records for the review (a GitHub review's commit_id); null for a dismissal. */
  readonly commit: string | null;
  /** For a dismissal: the review it withdrew, and who dismissed it. */
  readonly dismisses: string | null;
  readonly dismissedBy: string | null;
  readonly at: SourceTime;
};

export type RiskAcceptedItem = {
  readonly type: 'risk-accepted';
  readonly id: string;
  readonly obligation: string;
  readonly actor: string;
  readonly scope: string;
  readonly reason: string;
  readonly at: SourceTime;
  /** Optional boundary-verified SSH attestation metadata (zero raw signatures/PII). */
  readonly attestation?: OperatorAttestation;
};

export type CorrectionItem = {
  readonly type: 'correction';
  readonly id: string;
  /** The item corrected or retracted. The original stays in the ledger. */
  readonly corrects: string;
  readonly action: 'retract';
  readonly actor: string;
  readonly reason: string;
  readonly at: SourceTime;
};

export type MergeItem = {
  readonly type: 'merge';
  readonly id: string;
  readonly by: string;
  readonly headAtMerge: string;
  readonly landed: string;
  readonly method: MergeMethod;
  /** Computed by the CLI (patch IDs), since core can't run git. */
  readonly relation: LandedRelation;
  readonly at: SourceTime;
};

export type CollectedItem =
  | ActorItem
  | ParticipantItem
  | CommitItem
  | ChangedPathsItem
  | ObligationItem
  | LinkItem
  | AuthorizationItem
  | ClaimItem
  | EvidenceItem
  | SufficiencyItem
  | ReviewItem
  | RiskAcceptedItem
  | CorrectionItem
  | MergeItem;

/** How a request the run needed failed (ADR 0009): `too-large` is a diff the platform refused to return in full. */
export const unreachedResults = ['forbidden', 'not-found', 'too-large', 'error'] as const;
export type UnreachedResult = (typeof unreachedResults)[number];

/** What a source the run couldn't read would have recorded, so core can tell which answers a gap touches (ADR 0009). */
export type Affects =
  | { readonly kind: 'pr' | 'reviews' | 'participants' | 'merge' }
  | { readonly kind: 'evidence' | 'changed-paths' | 'commit'; readonly sha: string };
export const affectsKinds = ['pr', 'reviews', 'participants', 'merge', 'evidence', 'changed-paths', 'commit'] as const;

/** A source the run needed for this PR and couldn't read (ADR 0009). */
export type Unreached = {
  /** The request, as sent: method and path, e.g. `GET /repos/acme/pay/pulls/42/reviews`. */
  readonly request: string;
  readonly result: UnreachedResult;
  /** The HTTP status, or null when no response came. */
  readonly status: number | null;
  readonly affects: Affects;
};

/** A governed place's text as a run read it (ADR 0016). Core parses it; the text itself never reaches the ledger. */
export type PlaceRead = { readonly place: ClaimsPlace; readonly text: string };

/**
 * Who ran an operator command, as the operator declares it (ADR 0011, 2026-10-20 amendment): `person`, a person who
 * decided the act, or `agent`, an AI agent or another program, including a command an agent wrote that a person allowed.
 */
export const runByValues = ['person', 'agent'] as const;
export type RunBy = (typeof runByValues)[number];

/**
 * A collection run (recorded in the tenant's collection log), an operator action
 * through the CLI, or a change to the governed inputs in force (ADR 0006). An
 * operator action is one person's act: every item names that person, and it may
 * record their `actor` item when the ledger doesn't hold it yet (ADR 0011). It declares who ran the command, and
 * each item it records but the actor carries that declaration (ADR 0011, 2026-10-20 amendment). A
 * collection run lists every source it needed and couldn't read (ADR 0009), and
 * the PR's head SHA as it read it, or null when it couldn't read the PR (ADR 0010). A run lists the
 * governed places it read for claims, if any (ADR 0016): one it didn't list, it didn't read.
 */
export type CollectionStep =
  | {
      readonly kind: 'collection';
      readonly id: string;
      readonly start: string;
      readonly end: string;
      readonly head: string | null;
      readonly found: readonly CollectedItem[];
      readonly unreached: readonly Unreached[];
      readonly places?: readonly PlaceRead[];
    }
  | { readonly kind: 'operator'; readonly id: string; readonly at: string; readonly runBy: RunBy; readonly found: readonly CollectedItem[] }
  | { readonly kind: 'governance'; readonly id: string; readonly at: string; readonly governed: Governance };

export type CollectedInput = {
  readonly change: ChangeId;
  readonly tenant: Tenant;
  readonly steps: readonly CollectionStep[];
};
