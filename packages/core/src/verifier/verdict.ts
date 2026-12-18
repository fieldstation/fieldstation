// Deterministic change-verification verdict gate (lifted from legacy verdict.ts).
//
// Invariant: "Unknown is first-class." Nothing found, empty checks, blocked or
// unknown checks, checks inferred from code, or checks made with the agent's
// own tools never coerce into a verified pass.

export type BundleCheckOutcome = 'passed' | 'failed' | 'blocked' | 'unknown';
export type BundleEvidenceBasis = 'seen' | 'inferred' | 'own-tools';

/** What a review that verified nothing of its change says in place of its count of checks. */
export const CHANGE_UNVERIFIED = "Couldn't verify the change";

/** How many of a review's checks were reached, of how many it had. */
export interface Reached {
  readonly reached: number;
  readonly of: number;
}

/** A check, as far as whether it verified anything goes. */
export interface CheckVerdict {
  readonly outcome: BundleCheckOutcome | null;
  readonly basis?: BundleEvidenceBasis | null;
  /** Legacy compatibility flag: result was inferred from code, not seen. */
  readonly inferred?: boolean;
  /** Legacy compatibility flag: result was checked with the agent's own tools, not seen. */
  readonly own_tools?: boolean;
}

/**
 * Whether a check was reached: it passed or failed as `seen`, never inferred
 * from code nor checked with the agent's own tools.
 */
export function checkReached(c: CheckVerdict): boolean {
  if (c.outcome !== 'passed' && c.outcome !== 'failed') return false;
  if (c.basis !== undefined) {
    return c.basis === 'seen';
  }
  return c.inferred !== true && c.own_tools !== true;
}

/** How many of `checks` were reached. */
export function checksReached(checks: readonly CheckVerdict[]): Reached {
  let reached = 0;
  for (const c of checks) {
    if (checkReached(c)) reached++;
  }
  return { reached, of: checks.length };
}

/**
 * Of a review run (one with a plan) that completed: whether every one of its
 * checks was reached, and it had at least one. Returns `null` for non-review
 * runs or runs that did not complete.
 */
export function changeVerified(
  plan: boolean,
  end: string | null,
  checks: readonly CheckVerdict[],
): boolean | null {
  if (!plan || end !== 'completed') return null;
  const { reached, of } = checksReached(checks);
  return of > 0 && reached === of;
}

/**
 * Human-readable copy for a review that didn't verify its change:
 * "Partly verified: 1 of 15 checks reached" when it reached some,
 * "Couldn't verify the change" when it reached none.
 */
export function unverifiedWords({ reached, of }: Reached): string {
  return reached === 0
    ? CHANGE_UNVERIFIED
    : `Partly verified: ${reached} of ${of} checks reached`;
}

/**
 * A run's `unverifiedWords`, or `null` unless it is a completed review whose
 * change was not verified.
 */
export function unverifiedOf(run: {
  readonly change_verified: boolean | null;
  readonly checks: readonly CheckVerdict[];
}): string | null {
  return run.change_verified === false
    ? unverifiedWords(checksReached(run.checks))
    : null;
}
