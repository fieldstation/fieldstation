// The evidence contract (AGENTS.md, docs/brief.md): each obligation is tracked
// across these separate dimensions, never collapsed into one pass/fail field.
// Spellings are ADR 0004. Each is a closed set with no default value.

export const obligationAuthorities = [
  'approved-requirement',
  'approved-policy',
  'proposed-extraction',
  'suggested-risk-question',
  // No recorded authorizer. A linked ticket alone doesn't establish authority (ADR 0003).
  'unknown',
] as const;
export type ObligationAuthority = (typeof obligationAuthorities)[number];

export const claims = ['reported-pass', 'reported-failure', 'unaddressed', 'blocked-or-not-assessed'] as const;
export type Claim = (typeof claims)[number];

export const evidenceBases = ['approved-trusted-check-result', 'artifact-with-claim', 'assertion-only', 'none'] as const;
export type EvidenceBasis = (typeof evidenceBases)[number];

export const provenances = ['established', 'claimed', 'unknown'] as const;
export type Provenance = (typeof provenances)[number];

export const revisionApplicabilities = ['match-established', 'mismatch-established', 'unknown'] as const;
export type RevisionApplicability = (typeof revisionApplicabilities)[number];

export const sufficiencies = ['human-confirmed-in-scope', 'needs-review', 'insufficient', 'unknown'] as const;
export type Sufficiency = (typeof sufficiencies)[number];

/** One obligation's evidence state. Every dimension is required: none may be left out and defaulted. */
export type EvidenceDimensions = {
  readonly authority: ObligationAuthority;
  readonly claim: Claim;
  readonly basis: EvidenceBasis;
  readonly provenance: Provenance;
  readonly revision: RevisionApplicability;
  readonly sufficiency: Sufficiency;
};
