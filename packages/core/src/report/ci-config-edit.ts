import { assertNever } from '../assert-never.ts';
import { coversRun } from '../ledger/ci-config.ts';
import type { TypedEntry } from '../ledger/entries.ts';
import { globMatches } from '../ledger/glob.ts';
import type { CiConfigEdit } from './auditor-report.ts';

// ADR 0007, Evidence from a workflow the change edits, and its 2026-10-14 and
// 2026-10-15 amendments. Question 3 states whether the change a piece of evidence
// ran on edits its CI config against the merge base. For a repo workflow, CI config
// is anything under the platform's workflow directory. A governed CI-config entry
// recorded on the evidence, and covering it, adds its globs, whatever the runner:
// the entry is the tenant's statement that the repository configures that CI.
// Entries only add paths, never remove the directory. A path a list names is
// changed, whether or not the list may be cut off; a path it doesn't name is
// unchanged only if the list is complete. A rename changes both its paths. A
// `pull_request` run tested a merge of the head, which used the head's workflow
// files, so it reads the head's lists. No dimension changes: none of this evidence
// is trusted anyway.

/** GitHub's workflow directory: CI config for every repo workflow, whatever the governed entries say. */
export const workflowDirectory = '.github/workflows/';

const ref = (e: { readonly seq: number; readonly hash: string }) => ({ seq: e.seq, hash: e.hash });

/** The statement for one piece of evidence, or null when it isn't from a repo workflow and no recorded entry covers it. */
export function ciConfigEditOf(evidence: TypedEntry<'evidence'>, changed: readonly TypedEntry<'changed-paths'>[]): CiConfigEdit | null {
  const floor = evidence.producer.runner === 'repo-workflow';
  // Rechecked from the evidence's own run, as a recorded trust rule is: an entry that doesn't cover it adds nothing.
  const covering = evidence.ciConfig.filter((c) => coversRun(c, evidence.run));
  if (!floor && covering.length === 0) return null;
  const entries = covering.map((c) => c.id);

  const ranOn = evidence.ranOn;
  let revision: string;
  let what: string;
  let note = '';
  switch (ranOn.basis) {
    case 'platform-reported':
      revision = ranOn.sha;
      what = `the commit it ran on (${revision})`;
      break;
    case 'merge-of-head':
      revision = ranOn.head;
      what = `its head (${revision})`;
      note = " The run tested a merge of that head, which used the head's workflow files.";
      break;
    case 'poster-stated':
      revision = ranOn.sha;
      what = `the commit it ran on, as its poster states (${revision})`;
      break;
    case 'mismatch-stated':
    case 'unknown':
      return { value: 'unknown', revision: null, paths: [], entries, why: "The commit it ran on isn't established, so neither is what that commit changes.", support: [] };
    default:
      return assertNever(ranOn);
  }

  const counts = (p: string | null) => p !== null && ((floor && p.startsWith(workflowDirectory)) || covering.some((c) => c.paths.some((g) => globMatches(g, p))));
  const scope = [
    ...(floor ? [`under ${workflowDirectory}`] : []),
    ...(covering.length === 0 ? [] : [`matching CI-config ${covering.length === 1 ? 'entry' : 'entries'} ${covering.map((c) => `${c.id} (${c.paths.join(', ')})`).join(' or ')}`]),
  ].join(' or ');

  // Without an entry, the directory is all that is read: say so where it decides the value.
  const unread = covering.length === 0 ? ` It records no CI-config entry, so nothing outside ${workflowDirectory} is read as its CI config.` : '';

  const lists = changed.filter((c) => c.revision === revision);
  const naming = lists.filter((c) => c.paths.some((p) => counts(p.path) || counts(p.previous)));
  if (naming.length > 0) {
    const paths = [...new Set(naming.flatMap((c) => c.paths.flatMap((p) => [p.path, p.previous]).filter(counts)))] as string[];
    return { value: 'edits-ci-config', revision, paths, entries, why: `Against its merge base, ${what} changes ${paths.join(', ')}, ${scope}.${note}`, support: naming.map(ref) };
  }
  const complete = lists.filter((c) => c.complete);
  if (complete.length > 0) {
    return { value: 'no-ci-config-edit', revision, paths: [], entries, why: `A complete list of what ${what} changes against its merge base has no file ${scope}.${note}${unread}`, support: complete.map(ref) };
  }
  if (lists.length > 0) {
    return { value: 'unknown', revision, paths: [], entries, why: `${lists.length === 1 ? 'The list' : 'Each list'} of what ${what} changes against its merge base has no file ${scope}, but ${lists.length === 1 ? 'it' : 'each'} may be cut off.${note}${unread}`, support: lists.map(ref) };
  }
  return { value: 'unknown', revision, paths: [], entries, why: `No changed paths are recorded for ${what}.${note}`, support: [] };
}
