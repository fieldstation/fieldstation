import type { ChangedPathsItem, Policy } from '../input/collected.ts';
import { globMatches } from './glob.ts';
import { canonicalize } from './jcs.ts';

// What policies derive (ADR 0006, Policies, and its 2026-10-15 amendment). A list
// of changed paths is matched against every policy in force when it is recorded;
// a governance change matches each new or changed policy against every list
// recorded so far, going forward only. A match creates the policy's obligation,
// or a new version of it when the policy's text has changed since its latest
// version. Nothing is dropped: a removed policy derives nothing more. The
// validator and the writer both use this, so the IDs a claim may name are the IDs
// the ledger records. Pure: no hashing, so versions are told apart by their text.

/** The prefix of every ID core derives. An input item can't use it. */
export const derivedIdPrefix = 'policy:';

/** A list as matching needs it. */
export type PolicyList = Pick<ChangedPathsItem, 'id' | 'revision' | 'paths'>;

/** One match to record, and the obligation version it creates, if any. */
export type DerivedMatch = {
  readonly id: string;
  readonly policy: Policy;
  readonly list: PolicyList;
  /** The paths, new or old, that a selector glob matches, in list order. */
  readonly paths: readonly string[];
  readonly obligation: { readonly id: string; readonly supersedes: string | null } | null;
};

/** What has been derived so far: each policy's versions (ID and text) and its number of matches. */
export class PolicyTracker {
  readonly lists: PolicyList[] = [];
  readonly versions = new Map<string, { id: string; text: string }[]>();
  readonly matchCount = new Map<string, number>();

  /** A list recorded: matched against the policies in force. */
  listRecorded(list: PolicyList, inForce: readonly Policy[]): DerivedMatch[] {
    this.lists.push(list);
    return inForce.flatMap((p) => this.match(p, list));
  }

  /** A governance change: each new or changed policy, against every list recorded. */
  governanceChanged(before: readonly Policy[], after: readonly Policy[]): DerivedMatch[] {
    const was = new Map(before.map((p) => [p.id, canonicalize(p)]));
    return after.filter((p) => was.get(p.id) !== canonicalize(p)).flatMap((p) => this.lists.flatMap((l) => this.match(p, l)));
  }

  private match(policy: Policy, list: PolicyList): DerivedMatch[] {
    const paths = matchedPaths(policy, list);
    if (paths.length === 0) return [];
    const n = (this.matchCount.get(policy.id) ?? 0) + 1;
    this.matchCount.set(policy.id, n);
    const versions = this.versions.get(policy.id) ?? [];
    const latest = versions.at(-1);
    let obligation: DerivedMatch['obligation'] = null;
    if (latest?.text !== policy.text) {
      obligation = { id: obligationId(policy.id, versions.length + 1), supersedes: latest?.id ?? null };
      this.versions.set(policy.id, [...versions, { id: obligation.id, text: policy.text }]);
    }
    return [{ id: `${derivedIdPrefix}${policy.id}:match:${n}`, policy, list, paths, obligation }];
  }
}

/** The ID of a policy's nth obligation version: `policy:<id>`, then `policy:<id>:2`, and so on. */
export function obligationId(policy: string, n: number): string {
  return n === 1 ? `${derivedIdPrefix}${policy}` : `${derivedIdPrefix}${policy}:${n}`;
}

/** The paths of a list, new or old, that some glob of the policy's selector matches. A rename touches both. */
export function matchedPaths(policy: Policy, list: Pick<PolicyList, 'paths'>): string[] {
  const all = list.paths.flatMap((p) => (p.previous === null ? [p.path] : [p.path, p.previous]));
  return [...new Set(all.filter((path) => policy.selector.paths.some((g) => globMatches(g, path))))];
}
