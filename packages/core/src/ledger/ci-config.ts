import type { CiConfigEntry, Run } from '../input/collected.ts';

// ADR 0007, 2026-10-15 amendment, CI config: which governed CI-config entries cover
// a piece of evidence. The writer records every entry in force that covers it; the
// statement rechecks each recorded entry against the evidence's own run, as a
// recorded trust rule is rechecked.

/** Whether an entry covers evidence that ran this way: any GitHub Actions run, or a status whose context starts with the prefix, literally. */
export function coversRun(entry: CiConfigEntry, run: Run): boolean {
  switch (entry.covers.source) {
    case 'actions':
      return run.source === 'actions';
    case 'status':
      return run.source === 'status' && run.context.startsWith(entry.covers.contextPrefix);
  }
}

/** Every entry, in governed order, that covers the run. Paths add up, so none is left out for an earlier one. */
export function ciConfigFor(run: Run, entries: readonly CiConfigEntry[]): CiConfigEntry[] {
  return entries.filter((c) => coversRun(c, run));
}
