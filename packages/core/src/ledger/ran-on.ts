import { assertNever } from '../assert-never.ts';
import type { RevisionApplicability } from '../evidence/dimensions.ts';
import type { Run } from '../input/collected.ts';

// ADR 0007, Where evidence ran: what the platform establishes about the commit a
// run tested, and revision applicability against one commit. By commit, never by
// tree, so evidence from another revision never carries forward.

/** The commit a run tested, as far as the platform establishes it. */
export type RanOn =
  | { readonly basis: 'platform-reported'; readonly sha: string }
  /** A merge of `head` into the base as it was when the run started. Neither the merge nor the base is recorded. */
  | { readonly basis: 'merge-of-head'; readonly head: string }
  /** The commit a status's poster or local evidence bundle attached it to. The platform doesn't establish that it describes it. */
  | { readonly basis: 'poster-stated'; readonly sha: string }
  /** A local verification run whose observed target build changed mid-run (`build_state === "changed"`). */
  | { readonly basis: 'mismatch-stated'; readonly sha: string | null; readonly reason: 'build-changed' }
  | { readonly basis: 'unknown' };

/**
 * The ADR's table. A trigger not listed, or not recorded (ADR 0009), is `unknown`: a new mapping needs evidence of
 * what that trigger checks out, and an amendment to ADR 0007.
 */
export function ranOnOf(run: Run): RanOn {
  switch (run.source) {
    case 'actions':
      if (run.event === 'push') return { basis: 'platform-reported', sha: run.sha };
      if (run.event === 'pull_request') return { basis: 'merge-of-head', head: run.sha };
      return { basis: 'unknown' };
    case 'app-check-run':
      return { basis: 'platform-reported', sha: run.sha };
    case 'status':
      return { basis: 'poster-stated', sha: run.sha };
    case 'evidence-bundle':
      if (run.buildState === 'changed') return { basis: 'mismatch-stated', sha: run.sha, reason: 'build-changed' };
      if (run.sha !== null && (run.buildState === 'known' || run.prHeadServed === false)) {
        return { basis: 'poster-stated', sha: run.sha };
      }
      return { basis: 'unknown' };
    case 'none':
      return { basis: 'unknown' };
    default:
      return assertNever(run);
  }
}

/** One item's revision applicability for the assessed commit. */
export function revisionOf(ranOn: RanOn, sha: string): RevisionApplicability {
  switch (ranOn.basis) {
    case 'platform-reported':
      return ranOn.sha === sha ? 'match-established' : 'mismatch-established';
    case 'merge-of-head':
      // The merge may hold exactly the head's change, or a base the head didn't have; nothing kept says which.
      return ranOn.head === sha ? 'unknown' : 'mismatch-established';
    case 'poster-stated':
      // The poster's word that it describes this commit establishes nothing; that it names another commit does.
      return ranOn.sha === sha ? 'unknown' : 'mismatch-established';
    case 'mismatch-stated':
      return 'mismatch-established';
    case 'unknown':
      return 'unknown';
    default:
      return assertNever(ranOn);
  }
}
