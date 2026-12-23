import type { HandoffNotice, HandoffReport } from './handoff-report.ts';
import { code, entries, formatCommitSignature, formatOperatorAttestation, markdown, noticeTitle, text } from './markdown.ts';
import { renderSummary } from './render-summary.ts';

// Renders the handoff report as Markdown (docs/handoff-report.md), with the auditor
// report's helpers, so the same fact reads the same in both. It adds no fact and
// drops none. It names no flag: the flags are raised at merge, in the auditor report.

const titles: Record<HandoffNotice['id'], string> = {
  'before-merge': 'Not the record.',
  'not-audit-grade': noticeTitle['not-audit-grade'],
  'governed-inputs-operator-supplied': noticeTitle['governed-inputs-operator-supplied'],
  'trust-rules-tenant-statement': noticeTitle['trust-rules-tenant-statement'],
  'ci-config-tenant-statement': noticeTitle['ci-config-tenant-statement'],
  'unreached-sources': noticeTitle['unreached-sources'],
};

export function renderHandoffReport(report: HandoffReport): string {
  const u = report.answers.underReview;
  // Question 1 lists these in full, so the rest of the report can shorten them (docs/handoff-report.md).
  const listed = u.status === 'stated' ? [u.facts.head, ...u.facts.revisions.map((r) => r.sha)] : [];
  const { out, line, v, sha, why, answer, offered, policiesSection, table, time, actedBy, retracted, required, evidenceAndClaims, who, approver, splits, ending } = markdown('renderHandoffReport', listed);

  const { change } = report;
  line(`# Handoff report: ${change.host}/${change.owner}/${change.repo}#${change.number}`);
  line();
  line(`Tenant ${code(report.tenant)}. Mode ${code(report.mode)}. Ledger head: entry ${report.ledgerHead.seq}. Entry numbers below are positions in the ledger.`);
  line();

  renderSummary({ line, v, sha }, 'handoff', report.summary, report.notices.map((n) => titles[n.id]));

  line('## Notices');
  line();
  for (const n of report.notices) line(`- **${titles[n.id]}** ${why(n.why)}${entries(n.support)}`);
  line();

  // 1.
  line('## 1. What is under review, at which head?');
  line();
  answer(report.answers.underReview, report.gaps.underReview, (f) => {
    line(`The current head is ${code(f.head)}, as run ${code(f.readBy.run)} read it (started ${f.readBy.start}, ended ${f.readBy.end})${entries([f.readBy.ref])}.`);
    line();
    if (f.commit === null) line("- Its commit isn't recorded, so nothing is assessed at it.");
    else line(`- Its commit: tree ${code(f.commit.tree)}, ${formatCommitSignature(f.commit.verification)}, ${time(f.commit.at)}${entries([f.commit.ref])}.`);
    const p = f.changedPaths;
    if (p === null) line('- No list of the paths the head changes is recorded.');
    else line(`- The paths it changes against its merge base${p.complete ? '' : ', from a list that may be cut off'}: ${p.paths.map(code).join(', ')}${entries([p.ref])}.`);
    line();
    line('Revisions recorded on the PR:');
    line();
    for (const r of f.revisions) line(`- ${code(r.sha)} (tree ${code(r.tree)}, ${formatCommitSignature(r.verification)}), ${time(r.at)}${entries([r.ref])}`);
    line();
  });

  // 2.
  line('## 2. What is required, and who set it?');
  line();
  answer(report.answers.required, report.gaps.required, required);
  policiesSection(report.policies, 'head');

  // 3.
  line('## 3. What evidence is there for this head?');
  line();
  answer(report.answers.evidenceAtHead, report.gaps.evidenceAtHead, (f) => {
    if (f.obligations.length === 0) {
      // ADR 0010, 2026-10-19 amendment: the evidence is listed with nothing to count toward.
      line(`No obligation is in force at the head, ${sha(f.head)}, so no evidence counts toward one. Every piece of evidence recorded is listed below, with where it ran.`);
      line();
    } else {
      line(`At the head, ${sha(f.head)}, from each obligation's latest assessment there${entries(f.obligations.map((o) => o.assessment))}. Everything recorded counts, whatever its time. Evidence that ran on another commit never counts for this one.`);
      line();
      table(f.obligations);
      offered(f.obligations, 'state at the head');
    }
    evidenceAndClaims(f);
  });

  // 4.
  line('## 4. Who has approved so far, and at which head?');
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
      line(nb === null ? '- Stands: yes. Nothing recorded dismisses or replaces it.' : `- Stands: no, ${v(nb.state)} by ${code(nb.by)}.`);
      line(`- Stands for the head: ${v(a.forHead.value)}. ${why(a.forHead.why)}${entries(a.forHead.support)}`);
      line();
    }
  });
  const h = report.headFacts;
  line('### Facts at the head');
  line();
  line('The auditor report raises its flags at merge, from the approvals that stand then. These are the facts they rest on now, at the head. They change as the PR does.');
  line();
  const standing = h.standing.reviews === 'unknown' ? v('unknown') : h.standing.reviews.length === 0 ? 'none' : h.standing.reviews.map(code).join(', ');
  line(`- Approvals standing for the head: ${standing}. ${why(h.standing.why)}${entries(h.standing.support)}`);
  // `no` here is "not established", also when an approver's facts are unknown, so the label says so (ADR 0014, 2026-10-20 amendment).
  line(`- Established as from an independent human: ${v(h.independentHuman.value)}. ${why(h.independentHuman.why)}${entries(h.independentHuman.support)}`);
  line(`- All from an AI: ${v(h.allAi.value)}. ${why(h.allAi.why)}${entries(h.allAi.support)}`);
  line(`- An obligation short of resolved: ${v(h.obligationsShort.value)}. ${why(h.obligationsShort.why)}${entries(h.obligationsShort.support)}`);
  line();

  // 5.
  line('## 5. What is unresolved now, and who accepted that risk?');
  line();
  answer(report.answers.unresolved, report.gaps.unresolved, (f) => {
    line(f.obligations.length === 0 ? `At the head, ${sha(f.head)}.` : `At the head, ${sha(f.head)}, from each obligation's latest assessment there${entries(f.obligations.map((o) => o.assessment))}.`);
    line();
    table(f.obligations, 'No obligation is in force at the head.');
    splits(f.splits);
    for (const o of f.obligations) {
      line(`### ${code(o.obligation)}`);
      line();
      line(`- Unresolved: ${o.unresolved.length === 0 ? 'none. Every dimension holds a resolved value (ADR 0005).' : `${o.unresolved.map((d) => code(d)).join(', ')}.`}`);
      const none = o.riskRetracted.length === 0 ? 'none recorded. Nobody is on record as accepting this risk.' : 'none standing. Every acceptance recorded was retracted, as listed below.';
      if (o.riskAccepted.length === 0) line(`- Risk accepted: ${none}`);
      // Every acceptance that stands at the head, in recording order (ADR 0010, 2026-10-20 amendment).
      for (const r of o.riskAccepted) line(`- Risk accepted: by ${code(r.actor)} (${code(r.id)})${entries([r.ref])}. Scope: "${text(r.scope)}". Reason: "${text(r.reason)}" ${actedBy(r.actor, r.actorFacts, r.runBy)}${formatOperatorAttestation(r.attestation)}`);
      for (const x of o.riskRetracted) {
        line(`- Risk accepted by ${code(x.actor)} (${code(x.id)})${entries([x.ref])}, retracted by ${code(x.retractedBy)} (Retractions recorded, below). It doesn't make the risk accepted. Scope: "${text(x.scope)}". Reason: "${text(x.reason)}" ${actedBy(x.actor, x.actorFacts, x.runBy)}${formatOperatorAttestation(x.attestation)}`);
      }
      line();
    }
    // Every retraction recorded, whatever it retracts (ADR 0010, 2026-10-19 amendment, #107).
    line('### Retractions recorded');
    line();
    if (f.retractions.length === 0) line('None. No retraction is recorded.');
    for (const r of f.retractions) line(`- ${retracted(r, `${code(r.retracts)} retracted`, `Everything recorded counts at the head, so ${code(r.retracts)} is retracted there.`)}`);
    line();
  });

  ending(report.ledgerHead);
  return out.join('\n');
}
