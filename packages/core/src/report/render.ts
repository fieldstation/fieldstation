import { assertNever } from '../assert-never.ts';
import type { AuditorReport, ItemTiming } from './auditor-report.ts';
import { code, entries, entryRuns, formatCommitSignature, formatOperatorAttestation, items, markdown, noticeTitle, text } from './markdown.ts';
import { renderSummary } from './render-summary.ts';

// Renders the auditor report as Markdown (docs/auditor-report.md). It adds no
// fact and drops none: every answer, fact, flag, reason, and value in the
// structured report appears. Values are written verbatim in code font and
// explained once, in "Terms used". Free text from the ledger is shown with line
// breaks folded into spaces and in double quotes; the ledger keeps it as written.

export function renderAuditorReport(report: AuditorReport): string {
  const c = report.answers.changed;
  // Question 1 lists these in full, so the rest of the report can shorten them (docs/auditor-report.md).
  const listed = c.status === 'stated' ? [...c.facts.revisions.map((r) => r.sha), c.facts.mergedHead, c.facts.landed.sha] : [];
  const landed = c.status === 'stated' ? c.facts.landed.sha : null;
  const { out, line, v, sha, why, answer, snapshot, judgment, policiesSection, afterMergeLines, outcomes, table, time, actedBy, retracted, required, evidenceAndClaims, who, approver, splits, ending } = markdown('renderAuditorReport', listed);

  const { change } = report;
  line(`# Auditor report: ${change.host}/${change.owner}/${change.repo}#${change.number}`);
  line();
  line(`Tenant ${code(report.tenant)}. Mode ${code(report.mode)}. Ledger head: entry ${report.ledgerHead.seq}. Entry numbers below are positions in the ledger.`);
  line();

  renderSummary({ line, v, sha }, 'auditor', report.summary, report.notices.map((n) => noticeTitle[n.id]));

  line('## Notices');
  line();
  for (const n of report.notices) line(`- **${noticeTitle[n.id]}** ${why(n.why)}${entries(n.support)}`);
  line();

  line('## Flags');
  line();
  if (report.flags.length === 0) line('No flag is raised or undetermined.');
  for (const f of report.flags) line(`- ${v(f.id)} (${v(f.state)})${f.review === null ? '' : ` for ${code(f.review)}`}: ${why(f.why)}${entries(f.support)}`);
  line();

  // 1.
  line('## 1. What changed, at which revision?');
  line();
  answer(report.answers.changed, report.gaps.changed, (f) => {
    line('Revisions recorded on the PR:');
    line();
    for (const r of f.revisions) line(`- ${code(r.sha)} (tree ${code(r.tree)}, ${formatCommitSignature(r.verification)}), ${time(r.at)}${entries([r.ref])}`);
    line();
    line(`The revision merged, the PR head at merge, is ${code(f.mergedHead)}. Merged by ${code(f.mergedBy)}, ${time(f.mergedAt)}.`);
    line();
    const l = f.landed;
    line(`The commit that landed is ${code(l.sha)}, by ${v(l.method)}. Relation of its change to the merged head's: ${v(l.relation)}${entries([l.ref])}.`);
    line();
    // ADR 0005, 2026-10-19 amendment: unknown when the approvals that name it don't establish it, as the flag is undetermined (#119).
    // Each line ends with the fact's why, so the Markdown drops no reason.
    const approvals = l.approved.approvals.map((a) => `${code(a.id)} (entry ${a.ref.seq})`).join(', ');
    switch (l.approved.value) {
      case 'yes':
        line(`- ${approvals}, standing at merge, approved the landed commit. ${why(l.approved.why)}`);
        break;
      case 'unknown':
        line(`- Whether an approval standing at merge is for the landed commit is ${v('unknown')}: GitHub names it for ${approvals}. ${why(l.approved.why)}`);
        break;
      case 'no':
        line(`- ${why(l.approved.why)}`);
        break;
      default:
        assertNever(l.approved.value);
    }
    line(`- ${l.evidenceRanOn.atMerge.length > 0 ? `Evidence that existed at merge ran on the landed commit: ${outcomes(l.evidenceRanOn.atMerge)}.` : 'No evidence that existed at merge ran on the landed commit.'}`);
    if (l.evidenceRanOn.notAtMerge.length > 0) line(`- Evidence after the merge, or with timing unknown against it, ran on the landed commit: ${outcomes(l.evidenceRanOn.notAtMerge)}. It says nothing about the state at merge.`);
    // ADR 0007, 2026-10-15 amendment: a poster's statement places a status, so it is listed apart from evidence that ran there.
    if (l.posterStatedOn.atMerge.length > 0) line(`- Commit statuses that existed at merge, whose posters state the landed commit: ${outcomes(l.posterStatedOn.atMerge)}. A poster's statement doesn't establish that a status ran on it.`);
    if (l.posterStatedOn.notAtMerge.length > 0) line(`- Commit statuses after the merge, or with timing unknown against it, whose posters state the landed commit: ${outcomes(l.posterStatedOn.notAtMerge)}. A poster's statement doesn't establish that a status ran on it, and they say nothing about the state at merge.`);
    if (l.relation === 'patch-equivalent-established') line("- Patch equivalence doesn't make the evidence cover the landed commit: it sits on a base the evidence didn't run on.");
    if (l.relation === 'differs-established') line("- The landed change differs from the merged head's change, so evidence and approvals for the head don't describe it.");
    if (l.relation === 'unknown') line("- Whether the landed change matches the merged head's change is unknown.");
    line();
  });

  // 2.
  line('## 2. What was required, and who set the requirement?');
  line();
  answer(report.answers.required, report.gaps.required, required);
  policiesSection(report.policies, 'merge');

  // 3.
  line('## 3. What evidence existed when it was approved?');
  line();
  answer(report.answers.evidenceAtApproval, report.gaps.evidenceAtApproval, (f) => {
    // ADR 0014, 2026-10-19 amendment: with no approval, the evidence is listed with nothing to hold it against.
    line(
      f.approvals.length === 0
        ? "No approval is recorded, so no evidence is held against one, and none is shown as evidence anyone approved on. Every piece of evidence recorded is listed below, with where it ran. Question 5 says which existed at merge."
        : `An item existed at an approval only if both times are ${v('platform-recorded')} or ${v('pilotbook-recorded')}, the item's is strictly earlier, and, across different clocks, the gap is more than the clock-skew tolerance of ${f.skewToleranceSeconds} seconds. A snapshot says the evidence existed before the approval, not that the approver looked at it.`,
    );
    line();
    evidenceAndClaims(f);
    for (const a of f.approvals) {
      line(`### Approval ${code(a.review)}${entries([a.ref])}`);
      line();
      if (a.atMerge !== 'existed') {
        line(`Against the merge, this approval is ${v(a.atMerge)}, so it doesn't stand at merge (question 4).`);
        line();
      }
      line('When the approval was recorded:');
      line();
      snapshot(a.snapshot);
      for (const r of a.revisions) {
        line(`Revised after later collection${entries([r.ref])}:`);
        line();
        line(`- Collected after the approval was recorded, but existed before it: ${items(r.collectedAfterApproval)}`);
        snapshot(r);
      }
      line('Every claim, piece of evidence, link, and human judgment in the ledger, against this approval:');
      line();
      line('| Item | Timing | Collected after the approval was recorded | Retracted |');
      line('|---|---|---|---|');
      for (const row of itemRows(a.items)) {
        const i = row[0]!;
        const item = row.length === 1 ? `${code(i.id)} (entry ${i.ref.seq})` : `${row.length} items (${entryRuns(row.map((x) => x.ref))})`;
        line(`| ${item} | ${v(i.timing)} | ${i.collectedAfterApproval ? 'yes' : 'no'} | ${i.retractedBy === null ? 'no' : `by ${code(i.retractedBy)}`} |`);
      }
      line();
    }
  });

  // 4.
  line('## 4. Who approved it, human or AI, and were they independent?');
  line();
  answer(report.answers.approvals, report.gaps.approvals, (f) => {
    who(f);
    if (f.approvals.length === 0) {
      line('No approval is recorded.');
      line();
    }
    for (const a of f.approvals) {
      approver(a);
      const nb = a.notStandingBecause;
      const wa = a.withdrawnAfterMerge;
      if (a.stands) line(`- Stands at merge: yes.${wa === null ? '' : ` ${v(wa.state)} by ${code(wa.by)} after the merge, which doesn't withdraw it at merge.`}`);
      else if (nb!.state === 'not-before-merge') line(`- Stands at merge: no, ${v(nb!.state)}: against the merge it is ${v(nb!.timing)}.`);
      else line(`- Stands at merge: no, ${v(nb!.state)} by ${code(nb!.by)}.`);
      line();
    }
  });

  // 5.
  line('## 5. What stayed unresolved, and who accepted that risk?');
  line();
  answer(report.answers.unresolved, report.gaps.unresolved, (f) => {
    const m = f.atMerge;
    const at = f.obligations[0]?.atRevision;
    line(`${at === undefined ? 'At merge' : `At the revision merged, ${sha(at)}`}, from the merge's snapshot${entries([m.merge])}${m.revisedBy.length === 0 ? '' : `, as revised after later collection${entries(m.revisedBy)}`}. Only items that existed before the merge count. Nothing recorded after the merge changes this answer.`);
    line();
    line(`- Existed at merge: ${items(m.existed)}`);
    line(`- Timing unknown against the merge: ${items(m.timingUnknown)}`);
    if (m.collectedAfterMerge.length > 0) line(`- Collected after the merge was recorded, but existed before it: ${items(m.collectedAfterMerge)}`);
    line();
    table(f.obligations, 'No obligation applied at merge.');
    splits(f.splits);
    for (const o of f.obligations) {
      line(`### ${code(o.obligation)}`);
      line();
      line(`- Unresolved: ${o.unresolved.length === 0 ? 'none. Every dimension holds a resolved value (ADR 0005).' : `${o.unresolved.map((d) => code(d)).join(', ')}.`}`);
      const none = o.riskRetracted.length === 0 ? 'none recorded before the merge. Nobody is on record as accepting this risk at merge.' : 'none standing at merge. Every acceptance that existed at merge was retracted before it, as listed below.';
      if (o.riskAccepted.length === 0) line(`- Risk accepted: ${none}`);
      // Every acceptance that stands at merge, in recording order: a later one doesn't replace an earlier one (ADR 0010, 2026-10-20 amendment).
      for (const r of o.riskAccepted) line(`- Risk accepted: by ${code(r.actor)} (${code(r.id)})${entries([r.ref])}. Scope: "${text(r.scope)}". Reason: "${text(r.reason)}" ${actedBy(r.actor, r.actorFacts, r.runBy)}${formatOperatorAttestation(r.attestation)}`);
      for (const x of o.riskRetracted) {
        line(`- Risk accepted by ${code(x.actor)} (${code(x.id)})${entries([x.ref])}, retracted before the merge by ${code(x.retractedBy)} (Retractions in the merge's snapshot, below). It doesn't make the risk accepted at merge. Scope: "${text(x.scope)}". Reason: "${text(x.reason)}" ${actedBy(x.actor, x.actorFacts, x.runBy)}${formatOperatorAttestation(x.attestation)}`);
      }
      for (const later of o.riskAcceptedAfterMerge) {
        line(`- Risk accepted by ${code(later.actor)} (${code(later.id)}), ${time(later.at)}, ${v(later.timing)} against the merge${entries([later.ref])}. It doesn't make the risk accepted at merge. Scope: "${text(later.scope)}". Reason: "${text(later.reason)}" ${actedBy(later.actor, later.actorFacts, later.runBy)}${formatOperatorAttestation(later.attestation)}`);
      }
      line(`- Sufficiency judgments at merge: ${o.judgments.length === 0 ? 'none in the state at merge.' : ''}`.trimEnd());
      for (const j of o.judgments) line(`  - ${judgment(j)}`);
      line();
    }
    line("### Retractions in the merge's snapshot");
    line();
    if (f.retractions.length === 0) line("None. The merge's snapshot lists no retraction.");
    for (const r of f.retractions) {
      const consequence =
        r.timing === 'existed'
          ? `It existed at merge, so the state at merge holds ${code(r.retracts)} as retracted.`
          : `Its timing against the merge is ${v(r.timing)}, so the state at merge doesn't hold it, and holds ${code(r.retracts)} as it stood.`;
      line(`- ${retracted(r, `${code(r.retracts)} retracted`, consequence)}`);
    }
    line();
    line('### After the merge');
    line();
    if (f.afterMerge.length === 0) line("None. No item is recorded after the merge, and none outside the merge's snapshot has timing unknown against it.");
    else {
      line("Recorded in the ledger, but not part of the state at merge: each item's time is after the merge, or its timing against the merge is unknown.");
      line();
    }
    for (const l of afterMergeLines(f.afterMerge, landed)) line(`- ${l}`);
    line();
  });

  ending(report.ledgerHead);
  return out.join('\n');
}

/**
 * Question 3's table against an approval (docs/auditor-report.md, Question 3): items whose timing and late collection
 * match, none retracted, are one row, at the first one's place, with a count and their entries. A retracted item, or
 * one alone in its values, keeps a row of its own.
 */
function itemRows(items: readonly ItemTiming[]): ItemTiming[][] {
  const rows: ItemTiming[][] = [];
  const groups = new Map<string, ItemTiming[]>();
  for (const i of items) {
    if (i.retractedBy !== null) {
      rows.push([i]);
      continue;
    }
    const key = `${i.timing}\u0000${i.collectedAfterApproval}`;
    const group = groups.get(key);
    if (group !== undefined) group.push(i);
    else {
      const row = [i];
      groups.set(key, row);
      rows.push(row);
    }
  }
  return rows;
}
