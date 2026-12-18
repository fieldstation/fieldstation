import { assertNever } from '../assert-never.ts';
import { canonicalize } from './jcs.ts';
import type { Run } from '../input/collected.ts';

// ADR 0007, 2026-10-15 amendment (reruns): which evidence items are attempts of one
// check, as the platform's report puts them together. Never from names alone: two
// workflows can each have a job called `build`.

/**
 * The key two attempts of one check share, or null for an item that is an attempt of nothing else:
 * - a GitHub Actions run or another app's check run: its check suite and its check name;
 * - a commit status: its context and the SHA its poster gave;
 * - an artifact, or a check run whose suite isn't collected: null.
 */
export function attemptKeyOf(e: { readonly name: string; readonly run: Run }): string | null {
  const run = e.run;
  switch (run.source) {
    case 'actions':
    case 'app-check-run':
      return run.suite === null ? null : canonicalize({ suite: run.suite, name: e.name });
    case 'status':
      return canonicalize({ context: run.context, sha: run.sha });
    case 'evidence-bundle':
    case 'none':
      return null;
    default:
      return assertNever(run);
  }
}

/** Whether two items are attempts of one check. An item is never an attempt of another item with no key. */
export function sameCheck(a: { readonly name: string; readonly run: Run }, b: { readonly name: string; readonly run: Run }): boolean {
  const key = attemptKeyOf(a);
  return key !== null && key === attemptKeyOf(b);
}
