// Pure 0-token retest verdict and demotion rules (zero runtime deps, pure ES2024).
//
// Lifted from legacy Fieldstation `retests.ts` / `retestCount`:
// A reported "fixed" outcome never counts as fixed if the run did not complete,
// if the served build could not be verified, or if the retest ran against the
// exact same build SHA where the issue was originally observed.

import type { BuildState } from '../evidence/bundle.ts';

export const RETEST_OUTCOMES = [
  'fixed',
  'still-reproduces',
  'partly-fixed',
  'inconclusive',
] as const;
export type RetestOutcome = (typeof RETEST_OUTCOMES)[number];

/** A retest outcome, or that a finding was not retested at all. */
export type RetestState = RetestOutcome | 'not-retested';

export type RetestDemotion =
  | 'not-completed'
  | 'same-build'
  | 'unverified-build'
  | 'unserved-head'
  | 'no-evidence'
  | 'no-assertions';

export type RetestResult = 'passed' | 'failed' | 'unknown';

export const RETEST_WORDS: Readonly<Record<RetestState, string>> = {
  fixed: 'Fixed',
  'still-reproduces': 'Still reproduces',
  'partly-fixed': 'Partly fixed',
  inconclusive: 'Inconclusive',
  'not-retested': 'Not retested',
};

/** Each outcome's pass/fail/unknown mark (unknown is first-class). */
export const RETEST_RESULTS: Readonly<Record<RetestState, RetestResult>> = {
  fixed: 'passed',
  'still-reproduces': 'failed',
  'partly-fixed': 'failed',
  inconclusive: 'unknown',
  'not-retested': 'unknown',
};

export interface RetestEvaluationInput {
  readonly reported: RetestOutcome;
  readonly runEnd: string | null;
  readonly buildState: BuildState;
  readonly checkedSha: string | null;
  readonly priorBuildSha: string | null;
  /** Whether the served build matched the PR's expected head SHA (`false` demotes `fixed`). */
  readonly prHeadServed?: boolean | null | undefined;
  /** Whether the retest captured at least one non-withheld piece of evidence (`false` demotes `fixed`). */
  readonly hasEvidence?: boolean | undefined;
  /** Whether automated assertions (or absence of prior findings) verified the fix (`false` demotes `fixed`). */
  readonly hasAssertions?: boolean | undefined;
}

export interface RetestEvaluation {
  readonly reported: RetestOutcome;
  readonly counted: RetestOutcome;
  readonly demotion: RetestDemotion | null;
  readonly result: RetestResult;
}

/**
 * Evaluates a reported retest outcome against run completion and build provenance.
 * Only `fixed` can be demoted (to `inconclusive`); failures are never promoted.
 */
export function evaluateRetestOutcome(input: RetestEvaluationInput): RetestEvaluation {
  if (input.reported !== 'fixed') {
    return {
      reported: input.reported,
      counted: input.reported,
      demotion: null,
      result: RETEST_RESULTS[input.reported],
    };
  }
  if (input.runEnd !== 'completed') {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'not-completed',
      result: 'unknown',
    };
  }
  if (input.buildState !== 'known' || input.checkedSha === null) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'unverified-build',
      result: 'unknown',
    };
  }
  if (input.prHeadServed === false) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'unserved-head',
      result: 'unknown',
    };
  }
  if (input.priorBuildSha !== null && input.checkedSha === input.priorBuildSha) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'same-build',
      result: 'unknown',
    };
  }
  if (input.hasEvidence === false) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'no-evidence',
      result: 'unknown',
    };
  }
  if (input.hasAssertions === false) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'no-assertions',
      result: 'unknown',
    };
  }
  return {
    reported: 'fixed',
    counted: 'fixed',
    demotion: null,
    result: 'passed',
  };
}

/** Human-readable copy for a retest state, explaining why when demoted. */
export function retestWords(
  state: RetestState,
  demotion: RetestDemotion | null = null,
): string {
  if (demotion === 'not-completed') return 'Inconclusive (run did not complete)';
  if (demotion === 'same-build') return 'Not reproduced on the same build';
  if (demotion === 'unverified-build') return 'Inconclusive (served build unverified)';
  if (demotion === 'unserved-head') return 'Inconclusive (PR head not served)';
  if (demotion === 'no-evidence') return 'Inconclusive (no non-withheld capture evidence)';
  if (demotion === 'no-assertions') return 'Inconclusive (steps replayed; no automated assertions to verify fix)';
  return RETEST_WORDS[state];
}

const RETEST_SUMMARY_ORDER: readonly RetestState[] = [
  'fixed',
  'partly-fixed',
  'still-reproduces',
  'inconclusive',
  'not-retested',
];

/** Concise count summary (e.g. "1 fixed, 1 still reproduces"), or null if empty. */
export function retestsLine(states: readonly RetestState[]): string | null {
  const parts: string[] = [];
  for (const s of RETEST_SUMMARY_ORDER) {
    let n = 0;
    for (const t of states) {
      if (t === s) n++;
    }
    if (n > 0) parts.push(`${n} ${RETEST_WORDS[s].toLowerCase()}`);
  }
  return parts.length === 0 ? null : parts.join(', ');
}
