import type { EvidenceDimensions } from './dimensions.ts';

export const summaryLabels = ['observed', 'inferred', 'stale', 'missing', 'unknown'] as const;
export type SummaryLabel = (typeof summaryLabels)[number];

/**
 * Derives the display label for one obligation's evidence state (ADR 0004), or a claim's, which has no
 * authority (ADR 0016). The mapping never reads authority.
 * The label is for reports only. It is never stored as the record, and grading
 * reads the dimensions, not this. Rules apply in order; the first match wins.
 */
export function summaryLabel(dimensions: Omit<EvidenceDimensions, 'authority'> & Partial<Pick<EvidenceDimensions, 'authority'>>): SummaryLabel {
  const { claim, basis, provenance, revision, sufficiency } = dimensions;

  // 1. Nothing was claimed or assessed, yet evidence is recorded: the state contradicts itself.
  if ((claim === 'unaddressed' || claim === 'blocked-or-not-assessed') && basis !== 'none') return 'unknown';
  // 2. No evidence. Says nothing about the implementation or the product.
  if (basis === 'none') return 'missing';
  // 3. Evidence for another revision never carries forward.
  if (revision === 'mismatch-established') return 'stale';
  // 4. Unknown build identity is neither a match nor a mismatch.
  if (revision === 'unknown') return 'unknown';
  // 5. Evidence of unknown origin.
  if (provenance === 'unknown') return 'unknown';
  // 6. Evidence exists but a human judged it doesn't cover the obligation.
  if (sufficiency === 'insufficient') return 'missing';
  // 7. Only an approved trusted check, of established origin, confirmed by a human as sufficient.
  if (basis === 'approved-trusted-check-result' && provenance === 'established' && sufficiency === 'human-confirmed-in-scope') {
    return 'observed';
  }
  // 8. What remains: evidence at the matching revision, provenance established or claimed,
  //    sufficiency confirmed, unassessed, or under review, short of rule 7.
  return 'inferred';
}
