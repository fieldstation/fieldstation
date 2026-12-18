import type { RunBy } from '../input/collected.ts';
import type { FoundIn } from './entries.ts';

// Who ran an operator command, as the operator declared it (ADR 0011, 2026-10-20 amendment). Every item an operator
// step records carries the declaration, except the operator's own actor. Pilotbook can't check it: it is the
// operator's statement, never established.

/** The entry kinds an operator step's items record, which carry `runBy`. */
export const runByKinds = ['obligation', 'link', 'authorization', 'sufficiency', 'risk-accepted', 'correction'] as const;

/**
 * An entry's declaration: its `runBy`; `unknown` for an operator step's entry written before the declaration existed,
 * never `person`; null for an entry no operator step recorded, which declares nothing.
 */
export function declaredRunBy(e: { readonly kind: string; readonly foundIn?: FoundIn; readonly runBy?: RunBy }): RunBy | 'unknown' | null {
  if (e.foundIn?.step !== 'operator' || !(runByKinds as readonly string[]).includes(e.kind)) return null;
  return e.runBy ?? 'unknown';
}
