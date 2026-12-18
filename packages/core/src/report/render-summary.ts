import { assertNever } from '../assert-never.ts';
import type { AfterMergeItem, EntryRef } from './auditor-report.ts';
import type { RanOn } from '../ledger/ran-on.ts';
import { code, entries, entryRuns } from './markdown.ts';
import type { AuditorSummaryFacts, HandoffSummaryFacts, QuestionNumber, ReportKind, ReportSummary, SummaryAct, SummaryCondition, SummaryConditionId, SummaryShortfall } from './summary.ts';

// Renders a report's summary (ADR 0014), first after the title, with the report's own
// helpers so a value reads the same as in the answers. Each line names the question it
// comes from and the entries behind it. Conditions are sentences, never values: they
// aren't labels and have no entry in Terms used.

/** `sha` writes a commit SHA as the report does outside question 1. */
type Helpers = { readonly line: (s?: string) => void; readonly v: (value: string) => string; readonly sha: (s: string) => string };

/** Each condition as a noun phrase with no comma, for the line that names those not recorded, joined by semicolons. */
const phrase: Record<SummaryConditionId, string> = {
  'unread-sources': 'a source a run couldn\'t read',
  head: 'an unknown or unrecorded head',
  'policy-unknown': 'a policy whose applicability is unknown',
  'no-approval': 'no approval at all',
  'approval-other-revision': 'an approval of another commit',
  'approval-commit-not-established': 'an approval whose commit isn\'t established',
  'approval-withdrawn': 'a dismissed or replaced approval',
  'approver-fact-unknown': 'an approver with an unknown human, AI or independence fact',
  'ai-approver': 'an AI approver',
  acts: 'an act by a person',
  'failing-outcome': 'a failing outcome',
  'evidence-revision': 'evidence offered at another revision or an unknown one',
  'ci-config-edit': 'a CI-config edit or an unknown one',
  'status-by-author': 'a commit status whose poster is or may be the PR author',
  'after-merge': 'anything after the merge',
};

const and = (xs: readonly string[]) => (xs.length <= 1 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)!}`);

/** "(question 3; entries 12, 13)": the questions a line comes from and the entries behind it. */
function cite(questions: readonly QuestionNumber[], refs: readonly EntryRef[] = []): string {
  const qs = [...new Set(questions)].sort();
  const q = qs.length === 0 ? '' : `${qs.length === 1 ? 'question' : 'questions'} ${and(qs.map(String))}`;
  const e = entries(refs).slice(2, -1);
  return q === '' && e === '' ? '' : ` (${[q, e].filter((x) => x !== '').join('; ')})`;
}

/** A shortfall, briefly: an answer's reason stays in the answer, which the line names. */
function shortfall(s: SummaryShortfall): string {
  return s.kind === 'gap' ? `run ${code(s.run)} couldn't read ${code(s.request)}${entries([s.ref])}` : `question ${s.question} reads ${s.status === 'none' ? 'None' : 'Unknown'}`;
}
const shortfalls = (xs: readonly SummaryShortfall[]) => and(xs.map(shortfall));

export function renderSummary(h: Helpers, kind: ReportKind, summary: ReportSummary<AuditorSummaryFacts | HandoffSummaryFacts>, noticeTitles: readonly string[]): void {
  const { line, v, sha } = h;
  line('## Summary');
  line();
  const notices = noticeTitles.map((t) => t.replace(/\.$/, ''));
  line(`Derived from the answers below, which are the full account. It adds no fact, and covers only the conditions ADR 0014 lists. Read it with the notices below: ${and(notices)}.`);
  line();

  if (kind === 'auditor') auditorFacts(h, summary.facts as AuditorSummaryFacts);
  else handoffFacts(h, summary.facts as HandoffSummaryFacts);

  const holding = summary.conditions.filter((c) => c.state === 'holds');
  line('Recorded here:');
  line();
  if (holding.length === 0) line('- None of the listed conditions.');
  for (const c of holding) condition(h, kind, c);
  line();

  const notRecorded = summary.conditions.filter((c) => c.state === 'not-recorded');
  line(`Not recorded in this ledger, which doesn't show they didn't happen: ${notRecorded.length === 0 ? 'none of the listed conditions' : notRecorded.map((c) => phrase[c.id]).join('; ')}.`);
  line();
  const unknown = summary.conditions.filter((c) => c.state === 'unknown');
  if (unknown.length > 0) {
    line(`${v('unknown')} here, since something these conditions read can't be read:`);
    line();
    // Conditions left untold by the same shortfalls share a line.
    const groups = new Map<string, SummaryConditionId[]>();
    for (const c of unknown) if (c.state === 'unknown') groups.set(shortfalls(c.because), [...(groups.get(shortfalls(c.because)) ?? []), c.id]);
    for (const [why, ids] of groups) line(`- ${upper(ids.map((id) => phrase[id]).join('; '))}: ${why}.`);
    line();
  }
}

const upper = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

function auditorFacts({ line, v, sha }: Helpers, f: AuditorSummaryFacts): void {
  line('Flags, as the Flags section below states them:');
  line();
  if (f.flags.length === 0) line('- No flag is raised or undetermined.');
  for (const x of f.flags) line(`- ${v(x.id)} (${v(x.state)})${x.review === null ? '' : ` for ${code(x.review)}`}.`);
  line();
  const l = f.landed;
  // An answer's reason stays in the answer, which the line names.
  const status = (x: 'none' | 'unknown') => `**${x === 'none' ? 'None' : 'Unknown'}.** The answer says why.`;
  line(l.status === 'stated' ? `- The commit that landed${cite([1], [l.ref])}: ${sha(l.sha)}, by ${v(l.method)}. Relation of its change to the merged head's: ${v(l.relation)}.` : `- The commit that landed${cite([1])}: ${status(l.status)}`);
  const o = f.obligations;
  if (o.status !== 'stated') line(`- Obligations at merge${cite([5])}: ${status(o.status)}`);
  else if (o.inForce.length === 0) line(`- Obligations at merge${cite([5])}: none in the merge's snapshot.`);
  else line(`- Obligations at merge${cite([5])}: ${and(o.inForce.map(code))}. ${short(o.short)}`);
  line();
}

function handoffFacts({ line, v }: Helpers, f: HandoffSummaryFacts): void {
  line("Facts at the head, which the auditor report's flags will rest on at merge (question 4):");
  line();
  line(`- Approvals standing for the head: ${f.standing === 'unknown' ? v('unknown') : f.standing.length === 0 ? 'none' : and(f.standing.map(code))}.`);
  // R6: with no approval standing, a `no` is about the absence of approvals, not about an approver, so it says so.
  const vacuous = (value: string): string => (f.standing !== 'unknown' && f.standing.length === 0 && value === 'no' ? ', as no approval stands for the head' : '');
  // `no` is "not established", also when an approver's facts are unknown (ADR 0014, 2026-10-20 amendment).
  line(`- Established as from an independent human: ${v(f.independentHuman)}${vacuous(f.independentHuman)}.`);
  line(`- All from an AI: ${v(f.allAi)}${vacuous(f.allAi)}.`);
  line(`- An obligation short of resolved: ${v(f.obligationsShort)}${f.short.length === 0 ? '.' : `: ${and(f.short.map(dims))}.`}`);
  line();
}

function short(xs: readonly { readonly obligation: string; readonly unresolved: readonly string[] }[]): string {
  return xs.length === 0 ? 'None is short of resolved.' : `Short of resolved: ${and(xs.map(dims))}.`;
}

const dims = (x: { readonly obligation: string; readonly unresolved: readonly string[] }) => `${code(x.obligation)} (${and(x.unresolved.map(code))})`;

function condition(h: Helpers, kind: ReportKind, c: SummaryCondition & { readonly state: 'holds' }): void {
  const { line, v, sha } = h;
  const more = c.incomplete.length === 0 ? '' : ` It may be incomplete: ${shortfalls(c.incomplete)}.`;
  const headName = kind === 'auditor' ? 'the merged head' : 'the current head';
  switch (c.id) {
    case 'unread-sources':
      return line(`- Sources a run couldn't read: ${and(c.items.map((i) => `run ${code(i.run)} couldn't read ${code(i.request)}${cite(i.questions, [i.ref])}`))}.`);
    case 'head': {
      const head = c.items[0]!.head;
      return line(head === null ? `- The current head is ${v('unknown')}, so nothing is assessed${cite([1])}.${more}` : `- The head's commit, ${sha(head)}, isn't recorded, so nothing is assessed at it${cite([1])}.${more}`);
    }
    case 'policy-unknown':
      return line(`- Whether a policy applies is ${v('unknown')}: ${and(c.items.map((i) => `${code(i.policy)} (version "${i.version}")`))}${cite([2])}.${more}`);
    case 'no-approval':
      return line(`- No approval is recorded${cite([4])}.${more}`);
    case 'approval-other-revision':
      return line(
        `- Approvals of a commit other than ${headName}: ${and(c.items.map((i) => `${code(i.review)} of ${sha(i.revision)} (${i.stands ? 'standing' : 'not standing'}${kind === 'auditor' ? ' at merge' : ''})`))}${cite([1, 4], c.items.map((i) => i.ref))}.${more}`,
      );
    case 'approval-commit-not-established':
      return line(
        `- Approvals whose commit, as GitHub names it, isn't established as present before the approval: ${and(c.items.map((i) => `${code(i.review)} names ${sha(i.revision)} (${i.stands ? 'standing' : 'not standing'}${kind === 'auditor' ? ' at merge' : ''})`))}${cite([4], c.items.map((i) => i.ref))}.${more}`,
      );
    case 'approval-withdrawn':
      return line(`- Approvals withdrawn: ${and(c.items.map((i) => `${code(i.review)} (${v(i.state)} by ${code(i.by)})`))}${cite([4], c.items.map((i) => i.ref))}.${more}`);
    case 'approver-fact-unknown':
      return line(`- Approvers with a fact that is ${v('unknown')}: ${and(c.items.map((i) => `${code(i.review)} by ${i.actor === null ? 'no account the platform reports' : code(i.actor)} (${and([...i.facts])})`))}${cite([4], c.items.map((i) => i.ref))}.${more}`);
    case 'ai-approver':
      return line(`- Approvals from an actor whose AI fact is ${v('yes')}: ${and(c.items.map((i) => `${code(i.review)} by ${i.actor === null ? 'no account the platform reports' : code(i.actor)}`))}${cite([4], c.items.map((i) => i.ref))}.${more}`);
    case 'acts':
      for (const g of c.items) {
        const stated = [...new Set(g.acts.flatMap((a) => (a.independence === null ? [] : [a.independence])))];
        const once = stated.length === 1 ? stated[0]! : null;
        line(`- Acts by ${code(g.actor)}${once !== null ? `, independence ${v(once)}, as the answers state it with these acts` : stated.length === 0 ? ", whose independence these acts' answers don't state" : ''}:`);
        for (const a of g.acts) line(`  - ${act(h, a, once === null)}${cite([a.question], [a.ref])}.`);
      }
      if (more !== '') line(`- These acts${more.replace(' It', '')}`);
      return;
    case 'failing-outcome':
      return line(`- Evidence with outcome ${v('failure')}: ${and(c.items.map((i) => `${code(i.evidence)} (${ranOn(h, i.ranOn)}${i.retractedBy === null ? '' : `; retracted by ${code(i.retractedBy.actor)}, ${code(i.retractedBy.correction)}`})`))}${cite([3], c.items.map((i) => i.ref))}.${more}`);
    case 'evidence-revision':
      return line(
        `- Evidence offered ${kind === 'auditor' ? "in an approval's snapshot" : 'at the head'} whose revision isn't ${v('match-established')}: ${and(c.items.map((i) => `${code(i.evidence)} for ${code(i.obligation)} (${v(i.revision)})`))}${cite([3], c.items.map((i) => i.ref))}.${more}`,
      );
    case 'ci-config-edit':
      return line(`- Evidence whose change edits its CI config, or where that is ${v('unknown')}${cite([3])}: ${counted(c.items, (i, n) => `${n} ${v(i.value)}${i.paths.length === 0 ? '' : `: ${i.paths.map(code).join(', ')}`}`)}.${more}`);
    case 'status-by-author':
      return line(`- Commit statuses whose poster is the PR author, or where that is ${v('unknown')}${cite([3])}: ${counted(c.items, (i, n) => `${n} ${v(i.isAuthor)}`)}.${more}`);
    case 'after-merge':
      return line(`- After the merge, or with timing unknown against it${cite([5])}: ${counted(c.items, (i, n) => `${n} ${n === 1 ? kindNoun[i.kind][0] : kindNoun[i.kind][1]}, ${v(i.timing)}`)}.${more}`);
    default:
      return assertNever(c);
  }
}

/**
 * A condition written as counts (ADR 0014, 2026-10-19 amendment, counts): one group per set of values, in the order
 * its first item appears, each with its count and every entry in it. A group states what its items share, never an
 * outcome, so it can't read as a pass. `label` writes a group from any of its items and its count.
 */
function counted<T extends { readonly ref: EntryRef }>(items: readonly T[], label: (first: T, n: number) => string): string {
  const groups = new Map<string, T[]>();
  for (const i of items) {
    const key = label(i, 0);
    groups.set(key, [...(groups.get(key) ?? []), i]);
  }
  return [...groups.values()].map((xs) => `${label(xs[0]!, xs.length)} (${entryRuns(xs.map((x) => x.ref))})`).join('; ');
}

/** Each kind of item after the merge, singular and plural, for a count. */
const kindNoun: Record<AfterMergeItem['kind'], readonly [string, string]> = {
  authorization: ['authorization', 'authorizations'],
  claim: ['claim', 'claims'],
  evidence: ['piece of evidence', 'pieces of evidence'],
  link: ['link', 'links'],
  sufficiency: ['sufficiency judgment', 'sufficiency judgments'],
  'risk-accepted': ['risk acceptance', 'risk acceptances'],
  correction: ['correction', 'corrections'],
  obligation: ['obligation version', 'obligation versions'],
  review: ['review', 'reviews'],
};

/** The commit a failure ran on, as question 3 places it, briefly: its line there gives how the platform reported it. */
function ranOn({ v, sha }: Helpers, r: RanOn): string {
  switch (r.basis) {
    case 'platform-reported':
      return `on ${sha(r.sha)}`;
    case 'merge-of-head':
      return `on a merge of ${sha(r.head)} into the base`;
    case 'poster-stated':
      return `on ${sha(r.sha)}, as its poster states`;
    case 'mismatch-stated':
      return 'on a build that changed mid-run';
    case 'unknown':
      return `on a commit that is ${v('unknown')}`;
    default:
      return assertNever(r);
  }
}

/** One act, as a phrase. With `each`, the act states its own independence, since the actor's differ between acts. */
function act({ v }: Helpers, a: SummaryAct, each: boolean): string {
  const own = each && a.independence !== null ? `, independence ${v(a.independence)}` : '';
  const timing = 'timing' in a && a.timing !== null && a.timing !== 'existed' ? `, ${v(a.timing)} against the merge` : '';
  switch (a.kind) {
    case 'link':
      return a.obligation === null ? `linked ${a.item} (${code(a.id)})${own}` : `linked ${code(a.item)} to ${code(a.obligation)} (${code(a.id)})${own}`;
    case 'split':
      return `split ${code(a.obligation)} into ${and(a.parts.map(code))}${own}`;
    case 'authorization':
      return `authorized ${code(a.obligation)} (${code(a.id)}), which ${a.counts ? 'counts' : "doesn't count"}${own}`;
    case 'judgment':
      return `judged ${code(a.obligation)} ${v(a.value)} (${code(a.id)}), which ${a.counts ? 'counts' : "doesn't count"}${own}`;
    case 'risk-acceptance':
      return `accepted the risk of ${code(a.obligation)} (${code(a.id)})${timing}${own}`;
    case 'retraction':
      return `retracted ${code(a.retracts)} (${code(a.id)})${timing}${own}`;
    default:
      return assertNever(a);
  }
}
