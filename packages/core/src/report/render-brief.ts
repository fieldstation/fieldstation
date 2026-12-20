import { assertNever } from '../assert-never.ts';
import type { SourceTime } from '../input/collected.ts';
import type { DimensionName } from './auditor-report.ts';
import type { AttentionId, AttentionItem, BriefAct, CheckOnCommit, HandoffBrief, NotKnown, TimelineEvent } from './handoff-brief.ts';
import type { HandoffQuestionKey, HandoffReview } from './handoff-report.ts';
import { attentionIds } from './handoff-brief.ts';
import type { SummaryConditionId, SummaryShortfall } from './summary.ts';

// Renders the handoff brief as Markdown (docs/handoff-brief.md). It adds no fact and drops
// none: every attention item, unknown, check on the head, review, and commit in the
// structured brief has its line. Its wording is for the person deciding whether to
// approve: each item's why is about this approval, an unknown is stated as one in its
// first words, and nothing says what to do. People are named by the login the CLI
// passes for their pseudonym; with no name, the pseudonym stands.

/** A pseudonym's name, as the tenant's identity map holds it: a login, or erased. */
export type BriefName = { readonly login: string } | 'erased';
export type BriefNames = ReadonlyMap<string, BriefName>;

/** Each dimension in a fixed gloss of what it's about, never of its value (ADR 0004 keeps the six apart). */
const gloss: Record<DimensionName, string> = {
  authority: 'whether an approved source sets it',
  claim: 'whether anyone claims it is met',
  basis: 'what kind of evidence backs the claim',
  provenance: 'where that evidence came from',
  revision: 'whether the evidence is of this commit',
  sufficiency: "whether a person confirmed it's enough",
};

/** What each question of the full report answers, as a subject of "isn't known". */
const answerSubject: Record<HandoffQuestionKey, string> = {
  underReview: "What's under review",
  required: "What's required",
  evidenceAtHead: 'CI and other evidence on the latest commit',
  approvals: 'Who has approved',
  unresolved: 'Whether each requirement is met',
};

/** Where in the brief each question's answer is read, for a source Pilotbook couldn't read. */
const section: Record<HandoffQuestionKey, string> = {
  underReview: 'the latest commit',
  required: 'Required',
  evidenceAtHead: 'CI',
  approvals: 'the approvals',
  unresolved: 'Required',
};

/** Each summary condition as a noun phrase, for "whether the record shows …". */
const conditionPhrase: Record<SummaryConditionId, string> = {
  'unread-sources': "a source Fieldstation couldn't read",
  head: 'a latest commit not known or not recorded',
  'policy-unknown': 'a policy that may apply',
  'no-approval': 'no approval at all',
  'approval-other-revision': 'an approval of another commit',
  'approval-commit-not-established': 'an approval of a commit not yet seen',
  'approval-withdrawn': 'a dismissed or replaced approval',
  'approver-fact-unknown': "an approver Fieldstation can't tell is a person, an AI, or independent",
  'ai-approver': 'an approval by an AI',
  acts: 'an act by a person on a requirement',
  'failing-outcome': 'a check that reported failure',
  'evidence-revision': 'evidence of another commit, or of one not known',
  'ci-config-edit': 'a change to CI configuration',
  'status-by-author': "a commit status posted from the author's account",
  'after-merge': 'anything after the merge',
};

/** The head facts, as subjects of "isn't known". */
const headFactSubject: Record<'standing' | 'independentHuman' | 'allAi' | 'obligationsShort', string> = {
  standing: 'which approvals count for it',
  independentHuman: 'whether any approval for it is from a person independent of the author',
  allAi: 'whether every approval for it is from an AI',
  obligationsShort: 'whether a requirement is short of resolved there',
};

const and = (xs: readonly string[], conj = 'and') => (xs.length <= 1 ? (xs[0] ?? '') : `${xs.slice(0, -1).join(', ')} ${conj} ${xs.at(-1)!}`);
const upper = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
/** Code font that survives a backtick in free text, such as a check's name. */
const code = (s: string) => (s.includes('`') ? `\`\` ${s} \`\`` : `\`${s}\``);
/** Free text with its line breaks folded into spaces. */
const text = (s: string) => s.replace(/\s*\n\s*/g, ' ');
const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

export function renderHandoffBrief(brief: HandoffBrief, names: BriefNames = new Map()): string {
  const out: string[] = [];
  const line = (s = '') => out.push(s);
  const { change, attention, timeline } = brief;

  // --- Names, commits, and times ---
  const who = (actor: string | null): string => {
    if (actor === null) return "an account the platform doesn't name";
    const n = names.get(actor);
    return n === undefined ? code(actor) : n === 'erased' ? `${code(actor)} (identity erased)` : `@${n.login}`;
  };
  const whose = (actor: string | null) => (actor === null ? "an unnamed account's" : `${who(actor)}'s`);
  // Every commit the brief names, so a prefix resolves within it: 7 digits when that's unique, else 12 (ADR 0015).
  const shas = new Set<string>();
  if (brief.head !== null) shas.add(brief.head);
  for (const e of timeline.events) shas.add(e.kind === 'commit' ? e.sha : (e.review.commit ?? ''));
  for (const u of timeline.unseen) shas.add(u.sha);
  for (const r of timeline.unplaced) if (r.commit !== null) shas.add(r.commit);
  for (const a of attention) if (a.id === 'no-approval-for-head') for (const x of a.approvals) shas.add(x.commit);
  for (const a of attention) if (a.id === 'changes-requested') for (const x of a.reviews) if (x.commit !== null) shas.add(x.commit);
  shas.delete('');
  const sha = (s: string): string => {
    for (const n of [7, 12]) {
      const p = s.slice(0, n);
      if ([...shas].filter((x) => x.startsWith(p)).length === 1) return code(p);
    }
    return code(s);
  };
  /** A core reason, with each full SHA in it written as the brief writes it. */
  const reason = (s: string) => text(s).replace(/\b[0-9a-f]{40}\b/g, (x) => (shas.has(x) ? sha(x) : code(x)));
  // Times are HH:MM on GitHub's clock, with the date when the timeline spans more than one UTC day.
  const days = new Set([...timeline.events.map((e) => (e.kind === 'commit' ? e.firstSeen.at : e.review.at)), ...timeline.unseen.map((u) => u.at)].flatMap((at) => (at.basis === 'unknown' ? [] : [at.time.slice(0, 10)])));
  const clock = (time: string) => (days.size > 1 ? `${time.slice(0, 10)} ${time.slice(11, 16)}` : time.slice(11, 16));
  /** A timeline event's time: only events on GitHub's clock are placed, so it always has one. */
  const placedAt = (at: SourceTime) => (at.basis === 'unknown' ? '' : clock(at.time));
  const when = (at: SourceTime): string => {
    switch (at.basis) {
      case 'platform-recorded':
        return at.clock === 'github' ? `at ${clock(at.time)}` : `at ${clock(at.time)} on Jira's clock`;
      case 'pilotbook-recorded':
        return `at ${clock(at.time)} on Fieldstation's clock`;
      case 'pilotbook-seen':
        return `by ${clock(at.time)} on Fieldstation's clock`;
      case 'producer-reported':
        return `at ${clock(at.time)} on the author's clock`;
      case 'unknown':
        return 'at a time not known';
      default:
        return assertNever(at);
    }
  };
  const item = (id: AttentionId): number | null => {
    const i = attention.findIndex((a) => a.id === id);
    return i < 0 ? null : i + 1;
  };
  const requirement = (id: string): string => {
    const o = brief.required.status === 'stated' ? brief.required.obligations.find((x) => x.obligation === id) : undefined;
    return o === undefined ? code(id) : `${o.source.system} ${o.source.key}, ${o.source.part} (${code(id)})`;
  };
  const shortOn = (dims: readonly DimensionName[]) => `short on ${and(dims.map((d) => `${code(d)} (${gloss[d]})`))}`;
  // A check by its context or name, never by item ID (ADR 0015).
  const checks = [...(brief.ci.status === 'stated' ? brief.ci.checks : []), ...timeline.events.flatMap((e) => (e.kind === 'commit' ? e.checks : []))];
  const checkName = (evidence: string): string => {
    const c = checks.find((x) => x.attempts.some((a) => a.evidence === evidence));
    return c === undefined ? code(evidence) : code(c.name);
  };

  // --- CI: a check's outcomes, and a commit's checks as counts ---
  const outcomes = (c: CheckOnCommit): string | null => {
    const failure = c.attempts.find((a) => a.outcome === 'failure');
    const retracted = failure?.retracted == null ? '' : `, retracted by ${who(failure.retracted.actor)}`;
    const name = code(c.name);
    if (c.failed) {
      switch (c.latest) {
        case 'failure':
          return `**${name} reported failure**${retracted}`;
        case 'success':
          return `${name} reported failure${retracted}, then success on a rerun`;
        case 'pending':
          return `${name} reported failure${retracted}, then pending, with nothing after it`;
        case 'other':
          return `${name} reported failure${retracted}, then neither success nor failure`;
        default:
          return assertNever(c.latest);
      }
    }
    if (c.latest === 'pending') return `${name} reported pending, with nothing after it`;
    if (c.latest === 'other') return `${name} reported neither success nor failure`;
    return null;
  };
  const tally = (cs: readonly CheckOnCommit[]): string => {
    const passed = cs.filter((c) => c.latest === 'success').length;
    const notes = cs.flatMap((c) => outcomes(c) ?? []);
    return `${passed} of ${cs.length} ${plural(cs.length, 'check', 'checks')} reported success${notes.length === 0 ? '' : `; ${notes.join('; ')}`}.`;
  };
  /** Where the head's results come from: statuses by the account that posted them, check runs by where they ran (ADR 0015, 2026-10-20 amendment). */
  const sources = (head: string, cs: readonly CheckOnCommit[]): string => {
    const groups = new Map<string, CheckOnCommit[]>();
    for (const c of cs) {
      const key = c.source === 'status' ? `status ${c.poster?.actor ?? ''} ${c.poster?.isAuthor ?? ''}` : `${c.source} ${c.ranOn}`;
      groups.set(key, [...(groups.get(key) ?? []), c]);
    }
    const statuses: string[] = [];
    const runs: string[] = [];
    for (const g of groups.values()) {
      const c = g[0]!;
      const n = g.length;
      if (c.source === 'status') {
        const p = c.poster;
        const from =
          p === null || p.actor === null
            ? 'with no account recorded'
            : p.isAuthor === 'yes'
              ? `posted from the author's account (${who(p.actor)})`
              : p.isAuthor === 'unknown'
                ? `posted from ${whose(p.actor)} account, which isn't known to be the author's or not`
                : `posted from ${whose(p.actor)} account`;
        statuses.push(statuses.length === 0 ? `${n} ${plural(n, 'is a commit status', 'are commit statuses')} ${from}` : `${n} ${from.replace(/^posted /, '')}`);
        continue;
      }
      const on = c.ranOn === 'merge-of-head' ? `on ${sha(head)} merged with the base` : `on ${sha(head)}`;
      const kind =
        c.source === 'actions'
          ? plural(n, 'is a GitHub Actions run', 'are GitHub Actions runs')
          : c.source === 'app-check-run'
            ? plural(n, "is a GitHub App's check run", "are GitHub Apps' check runs")
            : c.source === 'evidence-bundle'
              ? plural(n, 'is a local verification bundle', 'are local verification bundles')
              : plural(n, 'is a result with no run', 'are results with no run');
      runs.push(`${n} ${kind} ${on}.`);
    }
    const s = statuses.length === 0 ? [] : [`${and(statuses)}: a status is whatever the account that posts it reports.`];
    return [...s, ...runs].join(' ');
  };

  // --- The heading ---
  const repo = `${change.owner}/${change.repo}#${change.number}`;
  line(`# Handoff brief: ${repo}`);
  line();
  const latest = brief.head === null ? `The latest commit isn't known (item ${item('head-unknown')}).` : `Latest commit ${sha(brief.head)}.`;
  const read =
    brief.read !== null
      ? `**Not merged** when Fieldstation read it, ${brief.read.end.slice(0, 10)} ${brief.read.end.slice(11, 16)} UTC.`
      : item('unread-sources') !== null
        ? "**No merge recorded.** Fieldstation's latest run couldn't read the PR, so whether it has merged since isn't known."
        : "**No merge recorded.** No run on record read the PR, so whether it has merged isn't known.";
  line(`${read} ${latest} This brief changes as the PR does; the record is the auditor report at merge.`);
  line();

  // --- Needs attention ---
  line('## Needs attention');
  line();
  if (attention.length === 0) {
    line(`None of the ${attentionIds.length} conditions on Fieldstation's list holds at the latest commit. The list is fixed and short, so this says nothing about the rest of the change.`);
    line();
  }
  attention.forEach((a, i) => {
    const { lead, rest, why } = attentionItem(a);
    line(`${i + 1}. **${lead}**${rest === '' ? '' : ` ${rest}`}`);
    line(`   Why: ${why}`);
  });
  if (attention.length > 0) line();

  function attentionItem(a: AttentionItem): { lead: string; rest: string; why: string } {
    switch (a.id) {
      case 'head-unknown':
        return {
          lead: a.head === null ? "The latest commit isn't known." : `What the latest commit, ${sha(a.head)}, contains isn't known.`,
          rest: a.head === null ? 'Nothing on record establishes which commit the PR is at.' : "Its commit isn't recorded.",
          why: "nothing in this brief can be tied to what you'd approve.",
        };
      case 'unread-sources':
        return {
          lead: "Fieldstation couldn't read part of the PR.",
          rest: `It couldn't read ${and(a.gaps.map((g) => `${code(g.request)}, which ${and([...new Set(g.questions.map((q) => section[q]))])} ${plural(new Set(g.questions.map((q) => section[q])).size, 'rests', 'rest')} on`))}.`,
          why: "what's below may be incomplete.",
        };
      case 'no-approval-for-head': {
        const untold = a.approvals.filter((x) => x.forHead === 'unknown');
        const others = a.approvals.filter((x) => x.forHead !== 'unknown');
        const otherText = others.map((x) => {
          const nb = x.notStandingBecause;
          return `${who(x.actor)} approved ${sha(x.commit)} ${when(x.at)}${nb === null ? '' : nb.state === 'dismissed' ? ', since dismissed' : ', since replaced by a later review'}`;
        });
        if (untold.length === 0) {
          return {
            lead: 'No approval counts for the latest commit.',
            rest: a.approvals.length === 0 ? 'No approval is recorded.' : `${upper(and(otherText))}.`,
            why: a.approvals.length === 0 ? "nobody's approval is on record for this change." : "an approval of an earlier commit doesn't cover what changed after it.",
          };
        }
        const one = untold.length === 1;
        const detail = untold.map((x) => {
          const seen = x.firstSeen === null ? `nothing on GitHub's clock shows ${sha(x.commit)} before it` : `${sha(x.commit)} first appears ${when(x.firstSeen.at)}`;
          return `GitHub names ${sha(x.commit)} for ${one ? 'the' : `${whose(x.actor)}`} approval ${when(x.at)}, but ${seen}.`;
        });
        return {
          lead: `Whether ${and(untold.map((x) => whose(x.actor)), 'or')} ${plural(untold.length, 'approval covers', 'approvals cover')} the latest commit isn't known.`,
          rest: [...detail, one ? 'The approval may have been of an earlier commit.' : 'Each may have been of an earlier commit.', ...(others.length === 0 ? [] : [`Also recorded: ${and(otherText)}.`])].join(' '),
          why: "an approval of an earlier commit doesn't cover what changed after it.",
        };
      }
      case 'no-independent-person': {
        if (!a.canTell) {
          return {
            lead: `Fieldstation can't tell whether ${and(a.approvers.map((x) => who(x.actor)), 'or')} is a person, or independent of the author.`,
            rest: a.approvers.map((x) => (x.actor === null ? "The platform doesn't name the account." : `${who(x.actor)} isn't on the roster in the governed file.`)).join(' '),
            why: 'at merge, the auditor report checks for an approval by a person independent of the author.',
          };
        }
        const facts = a.approvers.map((x) => {
          const n = who(x.actor);
          const said: string[] = [];
          if (x.isAuthor) said.push(`${n} is the PR's author.`);
          if (x.isPrompter) said.push(`${n} prompted the agent.`);
          if (x.human === 'no') said.push(x.ai === 'yes' ? `${n} is an AI.` : `${n} isn't a person.`);
          if (x.human === 'unknown') said.push(`Fieldstation can't tell whether ${n} is a person: they aren't on the roster in the governed file.`);
          if (x.independence === 'unknown') said.push(`Fieldstation can't tell whether ${n} is independent of whoever prompted the agent.`);
          if (said.length === 0 && x.forHead === 'unknown') said.push(`${n} is a person independent of the author, but whether their approval covers the latest commit isn't known${item('no-approval-for-head') === null ? '' : ` (item ${item('no-approval-for-head')})`}.`);
          return said.join(' ');
        });
        return {
          lead: 'No approver for the latest commit is known to be a person independent of the author and of whoever prompted the agent.',
          rest: facts.join(' '),
          why: 'at merge, the auditor report checks for an approval by a person independent of the author.',
        };
      }
      case 'all-ai':
        return { lead: 'Every approval for the latest commit is from an AI.', rest: `${upper(and(a.approvals.map((x) => who(x.actor))))} approved it.`, why: "no person's approval covers this commit." };
      case 'changes-requested':
        return {
          lead: a.reviews.length === 1 ? `${upper(whose(a.reviews[0]!.actor))} request for changes stands.` : 'Requests for changes stand.',
          rest: a.reviews.map((r) => `${upper(who(r.actor))} requested changes${r.commit === null ? '' : ` on ${sha(r.commit)}`} ${when(r.at)}, and nothing since has withdrawn it.`).join(' '),
          why: "the reviewer hasn't withdrawn it, whatever changed since. Nothing on record says whether the request was addressed.",
        };
      case 'failure-on-head': {
        const rerun = a.checks.some((c) => c.latest === 'success');
        const that = plural(a.checks.length, 'that check', 'those checks');
        return {
          lead: `${plural(a.checks.length, 'A check', 'Checks')} reported failure on the latest commit.`,
          rest: `${upper(a.checks.map((c) => outcomes(c)!.replace(/\*\*/g, '')).join('; '))}.`,
          why: `${rerun ? "a pass on a rerun doesn't undo the failure: " : ''}this commit failed ${that} at least once.`,
        };
      }
      case 'ci-config-edit': {
        const paths = [...new Set(a.evidence.flatMap((e) => (e.value === 'edits-ci-config' ? e.paths : [])))];
        const untold = [...new Set(a.evidence.filter((e) => e.value === 'unknown').map((e) => checkName(e.evidence)))];
        const edits = a.evidence.some((e) => e.value === 'edits-ci-config');
        return {
          lead: edits ? 'The change edits CI configuration.' : "Whether the change edits CI configuration isn't known.",
          rest: [
            ...(edits && paths.length > 0 ? [`It changes ${and(paths.map(code))}.`] : []),
            ...(untold.length === 0 ? [] : [edits ? `Whether it does isn't known for ${and(untold)}.` : `This is for ${and(untold)}, ${plural(untold.length, 'a check', 'checks')} on the latest commit.`]),
          ].join(' '),
          why: `${edits ? '' : 'if it does, '}checks on this change ran under the configuration it changes.`,
        };
      }
      case 'requirement-unresolved':
        return {
          lead: a.obligations.length === 1 ? "A requirement in force isn't resolved:" : "Requirements in force aren't resolved:",
          rest: `${a.obligations.map((o) => `${requirement(o.obligation)}, ${shortOn(o.unresolved)}`).join('; ')}.`,
          why: "it's required of this change, and what's on record doesn't show it met.",
        };
      case 'acts-not-independent':
        return {
          lead: "Someone who isn't independent acted on a requirement.",
          rest: a.actors.flatMap((x) => x.acts.map((y) => `${upper(who(x.actor))} ${act(y)}.`)).join(' '),
          why: "they aren't independent of the change.",
        };
      default:
        return assertNever(a);
    }
  }

  function act(a: BriefAct): string {
    switch (a.kind) {
      case 'risk-acceptance':
        return `accepted the risk of ${requirement(a.obligation)}`;
      case 'authorization':
        return `authorized ${requirement(a.obligation)}, which ${a.counts ? 'counts' : "doesn't count"}`;
      case 'judgment':
        return `judged ${requirement(a.obligation)} ${code(a.value)}, which ${a.counts ? 'counts' : "doesn't count"}`;
      case 'split':
        return `split ${requirement(a.obligation)} into ${a.parts.length} parts`;
      default:
        return assertNever(a);
    }
  }

  // --- CI on the latest commit ---
  const ci = brief.ci;
  line(ci.status === 'stated' ? `## CI on ${sha(ci.head)}` : '## CI on the latest commit');
  line();
  if (ci.status === 'unknown') line(item('head-unknown') !== null ? `Not known, since the latest commit isn't known (item ${item('head-unknown')}).` : `Not known: ${reason(ci.reason)}`);
  else if (ci.checks.length === 0) line('No check is recorded on it.');
  else {
    line(tally(ci.checks));
    line(sources(ci.head, ci.checks));
  }
  line();

  // --- The timeline ---
  line("## Timeline (GitHub's clock)");
  line();
  const reviews = [...timeline.events.flatMap((e) => (e.kind === 'review' ? [e.review] : [])), ...timeline.unplaced];
  const role = (r: HandoffReview) => (r.reviewer?.ai === 'yes' ? ' (AI)' : r.reviewer?.human === 'no' ? ' (not a person)' : '');
  const reviewText = (r: HandoffReview, seenBefore: boolean | null): string => {
    const n = `${who(r.actor)}${role(r)}`;
    const notYet = seenBefore === false ? ', not yet seen' : '';
    switch (r.state) {
      case 'approved':
        return `**${n} approved.** GitHub names ${sha(r.commit!)}${notYet}.`;
      case 'changes-requested':
        return `**${n} requested changes.** GitHub names ${sha(r.commit!)}${notYet}.`;
      case 'commented':
        return `${n} commented on ${sha(r.commit!)}${notYet}.`;
      case 'dismissed': {
        const target = reviews.find((x) => x.review === r.dismisses);
        const what = target === undefined ? `review ${code(r.dismisses ?? '')}` : `${whose(target.actor)} ${target.state === 'approved' ? 'approval' : target.state === 'changes-requested' ? 'request for changes' : 'review'}`;
        return `${upper(who(r.dismissedBy ?? r.actor))} dismissed ${what}.`;
      }
      default:
        return assertNever(r.state);
    }
  };
  const event = (e: TimelineEvent): string =>
    e.kind === 'commit' ? `- ${placedAt(e.firstSeen.at)} ${sha(e.sha)} first seen. ${tally(e.checks)}` : `- ${placedAt(e.review.at)} ${reviewText(e.review, e.commitSeenBefore)}`;
  if (timeline.events.length === 0) line("Nothing on record has a time on GitHub's clock.");
  for (const e of timeline.events) line(event(e));
  line();
  if (timeline.unseen.length > 0) {
    const label = (at: SourceTime) => {
      switch (at.basis) {
        case 'producer-reported':
          return `author's clock: ${clock(at.time)}`;
        case 'pilotbook-recorded':
          return `Fieldstation's clock: ${clock(at.time)}`;
        case 'pilotbook-seen':
          return `Fieldstation's clock: seen by ${clock(at.time)}`;
        case 'platform-recorded':
          return `${at.clock === 'github' ? "GitHub's" : "Jira's"} clock: ${clock(at.time)}`;
        case 'unknown':
          return 'time not known';
        default:
          return assertNever(at);
      }
    };
    line(`Also on the PR, with no CI on GitHub's clock: ${timeline.unseen.map((u) => `${sha(u.sha)} (${label(u.at)})`).join(', ')}.`);
    line();
  }
  if (timeline.unplaced.length > 0) {
    line(`Also recorded, with no time on GitHub's clock: ${timeline.unplaced.map((r) => reviewText(r, null).replace(/\.$/, '')).join('; ')}.`);
    line();
  }

  // --- Not known: every unknown once, grouped by what it follows from (docs/handoff-brief.md) ---
  if (brief.notKnown.length > 0) {
    line('## Not known');
    line();
    for (const l of notKnownLines(brief.notKnown)) line(`- ${l}`);
    line();
  }

  function notKnownLines(xs: readonly NotKnown[]): string[] {
    const headItem = item('head-unknown');
    const unreadItem = item('unread-sources');
    const first: string[] = [];
    const sinceHead: string[] = [];
    const sinceUnread: string[] = [];
    const approvals: Extract<NotKnown, { kind: 'approval-for-head' }>[] = [];
    const folded: string[] = [];
    const rest: string[] = [];
    const ciConfig: string[] = [];
    const posted = new Map<string, string[]>();
    const ptr = (id: AttentionId | null) => (id === null || item(id) === null ? '' : ` (item ${item(id)})`);
    const shortfall = (s: SummaryShortfall) => (s.kind === 'gap' ? `Fieldstation couldn't read ${code(s.request)}` : `${answerSubject[(['underReview', 'required', 'evidenceAtHead', 'approvals', 'unresolved'] as const)[s.question - 1]!].toLowerCase()} isn't known`);
    // An answer, head fact, or policy at an unassessed head is unknown because the head is (ADR 0010: nothing is assessed without one).
    const atHead = headItem !== null;
    for (const n of xs) {
      switch (n.kind) {
        case 'head':
          first.push(n.head === null ? `The latest commit (item ${headItem}).` : `What the latest commit, ${sha(n.head)}, contains (item ${headItem}).`);
          break;
        case 'answer':
          if (atHead && n.question !== 'underReview' && n.question !== 'approvals') sinceHead.push(answerSubject[n.question].replace(' on the latest commit', ' on it').toLowerCase().replace(/^ci/, 'CI'));
          // Question 2 is unknown at the head exactly when a policy's applicability is (handoff.ts), so its line says so.
          else if (n.question === 'required' && xs.some((x) => x.kind === 'policy')) break;
          else if (n.question === 'unresolved' && xs.some((x) => x.kind === 'head-fact' && x.fact === 'obligationsShort')) rest.push(`${answerSubject.unresolved}, and so ${headFactSubject.obligationsShort.replace(' there', ' at the latest commit')}: ${reason(n.reason)}`);
          else rest.push(`${answerSubject[n.question]} isn't known: ${reason(n.reason)}`);
          break;
        case 'condition': {
          if (unreadItem !== null && n.because.some((b) => b.kind === 'gap')) sinceUnread.push(conditionPhrase[n.condition]);
          else rest.push(`Whether the record shows ${conditionPhrase[n.condition]}: ${and(n.because.map(shortfall))}.`);
          break;
        }
        case 'head-fact':
          if (atHead && (brief.head === null || n.fact === 'obligationsShort')) sinceHead.push(headFactSubject[n.fact]);
          // Question 5's line states this one: the fact is read from that answer.
          else if (n.fact === 'obligationsShort' && xs.some((x) => x.kind === 'answer' && x.question === 'unresolved')) break;
          else if (n.fact !== 'standing' && n.fact !== 'obligationsShort' && xs.some((x) => x.kind === 'approval-for-head')) folded.push(headFactSubject[n.fact]);
          else rest.push(`${upper(headFactSubject[n.fact]).replace(' for it', ' for the latest commit').replace(' there', ' at the latest commit')}: ${reason(n.why)}`);
          break;
        case 'approval-for-head':
          if (atHead && brief.head === null) sinceHead.push(`whether ${whose(n.actor)} approval covers it`);
          else approvals.push(n);
          break;
        case 'approver-fact': {
          const p = ptr(n.item);
          const n2 = who(n.actor);
          // Human unknown comes only from an account on no roster, which also leaves AI unknown (ADR 0003, Actors).
          if (n.actor !== null && n.facts.includes('human') && n.facts.includes('ai')) rest.push(`Whether ${n2} is a person or an AI${p}: the roster and app list in the governed file don't name them.`);
          else {
            if (n.whys.human !== undefined) rest.push(`Whether ${n2} is a person${p}: ${reason(n.whys.human)}`);
            if (n.whys.ai !== undefined) rest.push(`Whether ${n2} is an AI${p}: ${reason(n.whys.ai)}`);
          }
          if (n.whys.independence !== undefined) rest.push(`Whether ${n2} is independent of the author and of whoever prompted the agent${p}: ${reason(n.whys.independence)}`);
          break;
        }
        case 'policy':
          if (atHead) sinceHead.push(`whether policy ${code(n.policy)} applies`);
          else rest.push(`Whether policy ${code(n.policy)} applies to this change${xs.some((x) => x.kind === 'answer' && x.question === 'required') ? ", and so what's required" : ''}: ${reason(n.why)}`);
          break;
        case 'ci-config-edit':
          ciConfig.push(checkName(n.evidence));
          break;
        case 'status-poster':
          posted.set(n.why, [...(posted.get(n.why) ?? []), checkName(n.evidence)]);
          break;
        case 'evidence-revision': {
          // A check's attempts share a line.
          const l = `Which commit ${checkName(n.evidence)} ran on, as offered for ${requirement(n.obligation)}.`;
          if (!rest.includes(l)) rest.push(l);
          break;
        }
        case 'act-independence':
          rest.push(`Whether ${who(n.actor)} is independent of the author and of whoever prompted the agent, for ${code(n.act)}.`);
          break;
        default:
          return assertNever(n);
      }
    }
    if (approvals.length > 0) {
      const head = brief.head === null ? 'the latest commit' : sha(brief.head);
      const p = approvals.every((x) => x.item !== null) ? ptr(approvals[0]!.item) : '';
      const so = folded.length === 0 ? '' : `, and so ${and(folded)}`;
      const why = p === '' ? `: ${approvals.map((x) => reason(x.why)).join(' ')}` : '.';
      first.push(`Whether ${and(approvals.map((x) => whose(x.actor)), 'or')} ${plural(approvals.length, 'approval covers', 'approvals cover')} ${head}${so}${p}${why}`);
    }
    if (ciConfig.length > 0) rest.push(`Whether the change edits CI configuration, for ${and([...new Set(ciConfig)])}${ptr('ci-config-edit')}.`);
    for (const [why, names] of posted) rest.push(`Whether the account that posted ${and([...new Set(names)])} is the author's: ${reason(why)}`);
    const groups = [
      ...(sinceHead.length === 0 ? [] : [`Since ${brief.head === null ? "the latest commit isn't known" : "what the latest commit contains isn't recorded"} (item ${headItem}), nothing at it is known either: ${sinceHead.join('; ')}.`]),
      ...(sinceUnread.length === 0 ? [] : [`Since Fieldstation couldn't read part of the PR (item ${unreadItem}), whether the record shows any of these isn't known: ${sinceUnread.join('; ')}.`]),
    ];
    return [...first, ...groups, ...rest];
  }

  // --- Required ---
  line('## Required');
  line();
  const linkGap = 'Whoever opens or edits the PR chooses which tickets to link, so a requirement nobody linked, such as a sign-off kept in a ticket, isn\'t here.';
  const r = brief.required;
  if (r.status === 'stated') {
    for (const o of r.obligations) {
      const state = o.unresolved === 'unknown' ? "whether it's resolved isn't known" : o.unresolved.length === 0 ? 'resolved' : shortOn(o.unresolved);
      line(`- ${o.source.system} ${o.source.key}, ${o.source.part} (${code(o.obligation)})${o.policy === null ? '' : `, from policy ${code(o.policy)}`}: ${state}.`);
    }
    line();
    line(linkGap);
  } else {
    const dna = r.policies.filter((p) => p.applies === 'does-not-apply').map((p) => code(p.id));
    const untold = r.policies.filter((p) => p.applies === 'unknown').map((p) => code(p.id));
    const applies = r.policies.filter((p) => p.applies === 'applies').map((p) => code(p.id));
    const parts = [
      ...(r.policies.length === 0 ? ['no policy is in force'] : []),
      ...(dna.length === 0 ? [] : [r.policies.length === 1 ? `the one policy, ${dna[0]}, doesn't apply to the paths this PR changes` : `${plural(dna.length, 'policy', 'policies')} ${and(dna)} ${plural(dna.length, "doesn't", "don't")} apply to the paths this PR changes`]),
      ...(applies.length === 0 ? [] : [`${plural(applies.length, 'policy', 'policies')} ${and(applies)} ${plural(applies.length, 'applies', 'apply')}`]),
      ...(untold.length === 0 ? [] : [`whether ${plural(untold.length, 'policy', 'policies')} ${and(untold)} ${plural(untold.length, 'applies', 'apply')} isn't known`]),
    ];
    line(`${r.status === 'none' ? 'Nothing on record.' : 'Not known.'} No ticket is linked, and ${and(parts)}. ${linkGap}`);
  }
  line();

  // --- The closing line: the notices in one sentence, and the full report ---
  const notice: Record<HandoffBrief['notices'][number], string | null> = {
    'before-merge': null,
    'not-audit-grade': null,
    'governed-inputs-operator-supplied': 'the governed file supplied by the operator',
    'trust-rules-tenant-statement': "trusted runners on the tenant's statement",
    'ci-config-tenant-statement': "CI-config paths on the tenant's statement",
    'unreached-sources': `sources Fieldstation couldn't read (item ${item('unread-sources')})`,
  };
  const withs = brief.notices.flatMap((id) => notice[id] ?? []);
  // Every ledger is written in shadow mode, and its report always carries the not-audit-grade notice (facts.ts).
  line('---');
  line(`Shadow mode${withs.length === 0 ? '' : `, with ${and(withs)}`}. Full record: \`fst brief ${repo} --tenant <dir> --full\``);
  return out.join('\n') + '\n';
}
