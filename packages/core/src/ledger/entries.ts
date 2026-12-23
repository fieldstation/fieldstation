import type { OperatorAttestation } from '../attestation/signature.ts';
import type { Claim, EvidenceBasis, ObligationAuthority, Provenance, RevisionApplicability, Sufficiency } from '../evidence/dimensions.ts';
import type { CheckboxState, ClaimsGrammar, DeclaredBasis, RowRefusal, TableRefusal } from '../claims/read.ts';
import type { ChangedPathsItem, ChangeId, ClaimsPlace, CiConfigEntry, CommitVerification, EvidenceItem, Policy, LandedRelation, MergeMethod, ReviewState, RunBy, SourceTime, TrustRule, Unreached } from '../input/collected.ts';
import type { EntryKind } from './ledger.ts';
import type { RanOn } from './ran-on.ts';

// The body of each ledger entry kind, beyond the envelope (ADR 0003). The format,
// independent of TypeScript, is docs/ledger-format.md. Entries refer to each other
// by position and hash, and to collected items by their IDs.

/** What a claim from a governed place states: a table row by position and the hash of its text, or a governed checkbox. */
export type ClaimStatement =
  | { readonly kind: 'table-row'; readonly grammar: ClaimsGrammar; readonly position: number; readonly hash: string }
  | { readonly kind: 'checkbox'; readonly id: string };

/** A ledger entry, by position and hash. */
export type Ref = { readonly seq: number; readonly hash: string };

/** A collected item (by its ID) and the entry that records it. */
export type ItemEntryRef = { readonly id: string; readonly ref: Ref };

/** The collection run, operator action, or governance change an entry came in with. */
export type FoundIn = { readonly step: 'collection' | 'operator' | 'governance'; readonly id: string };

/**
 * Who ran the operator command that recorded an item, as the operator declared it (ADR 0011, 2026-10-20 amendment).
 * Only an operator step's items carry it, and the writer always writes it there; one written before it existed has
 * none, and reads as `unknown` (`declaredRunBy`).
 */
type Declared = { readonly runBy?: RunBy };

/** The sections of the governed inputs, each pinned by its own hash (ADR 0006). */
export const governanceSections = ['roster', 'aiApps', 'automationApps', 'prompterSources', 'authorizationRules', 'sufficiencyRules', 'policies', 'trustRules', 'ciConfig'] as const;
export type GovernanceSection = (typeof governanceSections)[number];

export type ActorFactBasis = 'governed-roster' | 'platform-bot-account' | 'governed-ai-apps' | 'governed-automation-apps' | 'none';
/** One of an actor's two facts (ADR 0003, Actors), with how it is known. `none` goes with `unknown`. */
export type ActorFact = { readonly value: 'yes' | 'no' | 'unknown'; readonly basis: ActorFactBasis; readonly why: string };

export type Supported<T extends string> = { readonly value: T; readonly support: readonly Ref[] };

/** One obligation's six dimension values, each with the entries that justify it (ADR 0003, Support). */
export type SupportedDimensions = {
  readonly authority: Supported<ObligationAuthority>;
  readonly claim: Supported<Claim>;
  readonly basis: Supported<EvidenceBasis>;
  readonly provenance: Supported<Provenance>;
  readonly revision: Supported<RevisionApplicability>;
  readonly sufficiency: Supported<Sufficiency>;
};

export type ObligationSnapshot = { readonly obligation: ItemEntryRef; readonly dimensions: SupportedDimensions };

/**
 * The evidence state at an approval (ADR 0003, Time) or at the merge (ADR 0008):
 * the items that existed before it by the strict timing rule, the items whose order
 * can't be established, and the dimensions derived per obligation from the
 * existing items alone.
 */
export type EvidenceSnapshot = {
  /** The commit approved, or the head at merge; the dimensions are assessed at it. */
  readonly revision: string;
  readonly skewToleranceSeconds: number;
  readonly existed: readonly ItemEntryRef[];
  readonly timingUnknown: readonly ItemEntryRef[];
  readonly obligations: readonly ObligationSnapshot[];
};

export type Independence = {
  readonly value: 'independent' | 'not-independent' | 'unknown';
  readonly why: string;
  readonly support: readonly Ref[];
};

export type EntryBodies = {
  opened: { readonly change: ChangeId };
  /**
   * The governed inputs in force from here on (ADR 0006): the tenant's label, how
   * the set was approved, and SHA-256 of each section's JCS form. `step` is the
   * governance change that brought it, or null for the set the ledger opened with.
   */
  governance: {
    readonly version: string;
    readonly approval: 'operator-supplied';
    /** `claims` only when the governed inputs have a claims section, so ledgers pinned before ADR 0016 read the same. */
    readonly sections: { readonly [S in GovernanceSection]: string } & { readonly claims?: string };
    readonly step: string | null;
    /** The policies in force, copied in full: tenant rules, not personal data (ADR 0006, 2026-10-15 amendment). */
    readonly policies: readonly Policy[];
  };
  /** A run that found something new for this PR, or whose sources it couldn't read differ from the last entry's (ADR 0009). */
  /** `head`: the PR's head SHA as the run read it, or null when it couldn't read the PR (ADR 0010). */
  collection: { readonly run: { readonly id: string; readonly start: string; readonly end: string }; readonly head: string | null; readonly unreached: readonly Unreached[] };
  actor: {
    readonly id: string;
    readonly account: 'user' | 'bot' | 'unknown';
    readonly app: string | null;
    readonly human: ActorFact;
    readonly ai: ActorFact;
    /** Roster roles, from the governed inputs in force. */
    readonly roles: readonly string[];
    /** The governance entry in force when these facts were recorded (ADR 0006). */
    readonly governance: Ref;
    readonly foundIn: FoundIn;
  };
  participant: {
    readonly id: string;
    readonly role: 'author' | 'prompter' | 'co-author';
    readonly actor: string | null;
    readonly source: string;
    readonly detail: string;
    readonly at: SourceTime;
    /** How the role is known: the platform, a governed source, or the producer's say-so (ADR 0003, Participants). */
    readonly knownBy: 'platform' | 'governed-source' | 'producer-claim';
    /** The governance entry in force when `knownBy` was decided (ADR 0006). */
    readonly governance: Ref;
    readonly foundIn: FoundIn;
  };
  revision: {
    readonly sha: string;
    readonly tree: string;
    readonly parents: readonly string[];
    readonly at: SourceTime;
    /** Optional platform-reported commit signature verification (informational, zero PII). */
    readonly verification?: CommitVerification;
    readonly foundIn: FoundIn;
  };
  /** The paths a head revision changes against its merge base, as collected (ADR 0007, 2026-10-14 amendment). */
  'changed-paths': Omit<ChangedPathsItem, 'type'> & { readonly foundIn: FoundIn };
  /**
   * A policy in force whose selector matched a head revision's changed paths (ADR 0006, Policies). Derived by
   * core when the list is recorded, or at a governance change that brings a new or changed policy.
   */
  'policy-match': {
    readonly id: string;
    /** The policy's ID and version, and SHA-256 of its text. */
    readonly policy: { readonly id: string; readonly version: string; readonly contentHash: string };
    readonly revision: string;
    readonly changedPaths: ItemEntryRef;
    /** The paths, new or old, that a selector glob matched. */
    readonly paths: readonly string[];
    /** The governance entry in force, which holds the policy. */
    readonly governance: Ref;
    readonly foundIn: FoundIn;
  };
  obligation: {
    readonly id: string;
    readonly source: { readonly system: string; readonly key: string; readonly part: string; readonly contentHash: string };
    readonly text: string;
    /** The ticket link it applies through; null for a part of a split criterion, or a policy's obligation. */
    readonly link: ItemEntryRef | null;
    /** For a policy's obligation: the match that created this version (ADR 0006, Policies). Otherwise null. */
    readonly match: ItemEntryRef | null;
    /** The version this one replaces (ADR 0006, Versions). */
    readonly supersedes: ItemEntryRef | null;
    /** For a part of a split criterion: the version split. */
    readonly parent: ItemEntryRef | null;
    /** For a part: the actor who split the criterion (ADR 0011). Otherwise null. */
    readonly splitBy: string | null;
    readonly at: SourceTime;
    readonly foundIn: FoundIn;
  } & Declared;
  link: {
    readonly id: string;
    readonly subject:
      | { readonly kind: 'ticket'; readonly system: string; readonly key: string }
      | { readonly kind: 'evidence'; readonly evidence: ItemEntryRef; readonly obligation: ItemEntryRef };
    readonly via: string;
    readonly actor: string | null;
    readonly at: SourceTime;
    readonly foundIn: FoundIn;
  } & Declared;
  authorization: {
    readonly id: string;
    readonly obligation: string;
    readonly actor: string;
    readonly via: string;
    readonly contentHash: string;
    readonly at: SourceTime;
    /** The governed authorization rule `via` matched when recorded, or null if none did. */
    readonly rule: { readonly id: string; readonly role: string | null } | null;
    /** The governance entry in force when recorded (ADR 0006). */
    readonly governance: Ref;
    /** Whether `contentHash` is the named obligation version's content hash. */
    readonly contentHashMatches: boolean;
    readonly foundIn: FoundIn;
  } & Declared;
  /**
   * A claim. One core derives from a governed place (ADR 0016) has no obligation and no actor, a statement, and, for
   * a table row, what it declares and what its links and revision resolved to when recorded. A collected claim has
   * null for each of those four.
   */
  claim: {
    readonly id: string;
    readonly obligation: string | null;
    /** Null for a claim from a governed place: who wrote or checked it isn't known (ADR 0016). */
    readonly actor: string | null;
    readonly value: Claim;
    readonly where: string;
    readonly statement: ClaimStatement | null;
    /** What a table row declares, in recognized forms only (ADR 0016, 2026-10-20 amendment). */
    readonly declared: { readonly basis: DeclaredBasis | null; readonly revision: string } | null;
    /** A table row's How shown links: the recorded evidence they resolved to, and how many resolved to nothing. */
    readonly pointers: { readonly evidence: readonly ItemEntryRef[]; readonly unresolved: number } | null;
    /** A table row's declared revision, resolved to a recorded commit, or `unknown`. */
    readonly revision: { readonly sha: string; readonly ref: Ref } | 'unknown' | null;
    readonly at: SourceTime;
    readonly foundIn: FoundIn;
  };
  /**
   * What a run read in a governed place (ADR 0016): the table, its rows with the claim each is or why it was
   * refused, and each governed checkbox. Written when it differs from the place's last, after the claims it cites.
   */
  'claims-read': {
    readonly place: ClaimsPlace;
    readonly grammar: ClaimsGrammar;
    readonly table:
      | { readonly result: 'not-found' }
      | { readonly result: 'refused'; readonly reason: TableRefusal }
      | { readonly result: 'read'; readonly rows: readonly { readonly position: number; readonly hash: string; readonly claim: ItemEntryRef | null; readonly refused: RowRefusal | null }[] };
    readonly checkboxes: readonly { readonly id: string; readonly state: CheckboxState; readonly claim: ItemEntryRef | null }[];
    readonly foundIn: FoundIn;
  };
  evidence: {
    readonly id: string;
    /** The item's `kind`, renamed so it doesn't clash with the envelope's. */
    readonly evidenceKind: EvidenceItem['kind'];
    readonly name: string;
    readonly outcome: EvidenceItem['outcome'];
    readonly asserts: string;
    /** How it ran, as the platform reported it. */
    readonly run: EvidenceItem['run'];
    /** The commit it tested, placed from `run` when recorded (ADR 0007). */
    readonly ranOn: RanOn;
    readonly producer: EvidenceItem['producer'];
    /** For a commit status, the account that posted it, or null; null for any other kind (ADR 0007, 2026-10-15 amendment). */
    readonly poster: string | null;
    readonly locator: string;
    readonly contentHash: string;
    readonly at: SourceTime;
    /** Optional boundary-verified SSH attestation metadata (zero raw signatures/PII). */
    readonly attestation?: OperatorAttestation;
    /** The first governed trust rule in force that it met when recorded, in full; null if none (ADR 0007). */
    readonly trustRule: TrustRule | null;
    /** Every governed CI-config entry in force that covered it when recorded, in full; possibly none (ADR 0007, 2026-10-15 amendment). */
    readonly ciConfig: readonly CiConfigEntry[];
    /** The governance entry in force when recorded. */
    readonly governance: Ref;
    readonly foundIn: FoundIn;
  };
  sufficiency: {
    readonly id: string;
    readonly obligation: string;
    readonly actor: string;
    readonly value: 'human-confirmed-in-scope' | 'needs-review' | 'insufficient';
    readonly scope: string;
    readonly revision: string;
    readonly reason: string;
    /** The evidence judged. */
    readonly evidence: readonly ItemEntryRef[];
    readonly coversWholeCriterion: boolean;
    readonly at: SourceTime;
    /** Optional boundary-verified SSH attestation metadata (zero raw signatures/PII). */
    readonly attestation?: OperatorAttestation;
    /** The first governed sufficiency rule in force whose role, if any, the judge held when recorded; null if none (ADR 0007). */
    readonly rule: { readonly id: string; readonly role: string | null } | null;
    /** The governance entry in force when recorded. */
    readonly governance: Ref;
    readonly foundIn: FoundIn;
  } & Declared;
  review: {
    readonly id: string;
    readonly reviewer: string | null;
    readonly state: ReviewState;
    readonly commit: string | null;
    readonly dismisses: string | null;
    readonly dismissedBy: string | null;
    readonly at: SourceTime;
    /** For an approval: independence when recorded. Null for any other state. */
    readonly independence: Independence | null;
    /** For an approval: the snapshot computed when it was recorded, never altered. Null for any other state. */
    readonly snapshot: EvidenceSnapshot | null;
    readonly foundIn: FoundIn;
  };
  /** A snapshot recomputed after late collection, for the approval or the merge `of` names. The original stays as written. */
  'snapshot-revised': { readonly of: ItemEntryRef; readonly reason: string; readonly snapshot: EvidenceSnapshot };
  'risk-accepted': {
    readonly id: string;
    readonly obligation: string;
    readonly actor: string;
    readonly scope: string;
    readonly reason: string;
    readonly at: SourceTime;
    /** Optional boundary-verified SSH attestation metadata (zero raw signatures/PII). */
    readonly attestation?: OperatorAttestation;
    readonly foundIn: FoundIn;
  } & Declared;
  /** `actor` is null only for a retraction core derives when a run sees a claim changed or gone (ADR 0016). */
  correction: { readonly id: string; readonly corrects: ItemEntryRef; readonly action: 'retract'; readonly actor: string | null; readonly reason: string; readonly at: SourceTime; readonly foundIn: FoundIn } & Declared;
  merge: {
    readonly id: string;
    readonly by: string;
    readonly headAtMerge: string;
    readonly landed: string;
    readonly method: MergeMethod;
    readonly relation: LandedRelation;
    readonly at: SourceTime;
    /** The state at merge, computed when the merge was recorded, never altered (ADR 0008). */
    readonly snapshot: EvidenceSnapshot;
    readonly foundIn: FoundIn;
  };
  /** One obligation's dimension values at one revision, derived from everything recorded so far. */
  assessment: { readonly obligation: ItemEntryRef; readonly revision: string; readonly dimensions: SupportedDimensions };
};

export type Envelope = {
  readonly v: 1;
  readonly seq: number;
  readonly prev: string | null;
  readonly hash: string;
  readonly tenant: string;
  readonly mode: 'shadow';
  readonly recordedAt: string;
  readonly recordedBy: string;
};

/** A ledger entry with its typed body. */
export type TypedEntry<K extends EntryKind = EntryKind> = K extends EntryKind ? Envelope & { readonly kind: K } & EntryBodies[K] : never;
