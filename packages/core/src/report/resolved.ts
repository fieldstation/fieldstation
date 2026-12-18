import type { EvidenceDimensions } from '../evidence/dimensions.ts';
import type { DimensionName } from './auditor-report.ts';

// ADR 0005, Unresolved: an obligation is resolved only when all six dimensions
// hold one of these values. Any other value, `unknown` included, is unresolved.
// Reads the dimensions, never the summary label.

const resolved: { readonly [K in DimensionName]: readonly EvidenceDimensions[K][] } = {
  authority: ['approved-requirement', 'approved-policy'],
  claim: ['reported-pass'],
  basis: ['approved-trusted-check-result', 'artifact-with-claim'],
  provenance: ['established'],
  revision: ['match-established'],
  sufficiency: ['human-confirmed-in-scope'],
};

/** The dimensions short of resolved, in the contract's order. Empty when the obligation is resolved. */
export function unresolvedDimensions(d: EvidenceDimensions): DimensionName[] {
  const out: DimensionName[] = [];
  if (!resolved.authority.includes(d.authority)) out.push('authority');
  if (!resolved.claim.includes(d.claim)) out.push('claim');
  if (!resolved.basis.includes(d.basis)) out.push('basis');
  if (!resolved.provenance.includes(d.provenance)) out.push('provenance');
  if (!resolved.revision.includes(d.revision)) out.push('revision');
  if (!resolved.sufficiency.includes(d.sufficiency)) out.push('sufficiency');
  return out;
}
