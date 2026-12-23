import { assertNever } from '../assert-never.ts';
import type { OperatorAttestation } from '../attestation/signature.ts';
import type { Affects, CommitVerification, EvidenceItem, Run, SourceTime } from '../input/collected.ts';
import type { RanOn } from '../ledger/ran-on.ts';
import { utcSeconds } from '../time/utc.ts';
import type {
  ActorFacts,
  RunByFacts,
  AfterMergeItem,
  CiConfigEdit,
  Answer,
  ApprovalsFacts,
  EntryRef,
  EvidenceAtApprovalFacts,
  GapFacts,
  ItemRef,
  JudgmentFacts,
  LinkFacts,
  Notice,
  ObligationState,
  OutcomeRef,
  PolicyFacts,
  PosterFacts,
  RequiredFacts,
  RecordedRetraction,
  Snapshot,
  UnresolvedFacts,
} from './auditor-report.ts';
import { terms } from './terms.ts';

// The Markdown both reports are rendered with (docs/auditor-report.md): values from
// a closed set verbatim in code font and explained once, in "Terms used"; free text
// from the ledger with line breaks folded into spaces and in double quotes; entries
// by position. `markdown` collects the lines and the terms used.

/** Question 3's evidence as listed: a check with its attempts in source-time order, or a lone item with no check. */
type CheckUnit = { readonly check: EvidenceAtApprovalFacts['checks'][number] | null; readonly attempts: readonly EvidenceAtApprovalFacts['evidence'][number][] };

export function markdown(renderer: string, listedInFull: readonly string[] = []) {
  const used = new Set<string>();
  // A commit SHA outside question 1 is written as its first 12 digits when question 1 lists it in full and no other
  // SHA listed there shares them, so a prefix always resolves within the report. Any other SHA is written in full.
  const prefixes = new Map<string, string>();
  for (const s of new Set(listedInFull)) {
    const p = s.slice(0, 12);
    if (p.length < s.length && [...new Set(listedInFull)].filter((x) => x.startsWith(p)).length === 1) prefixes.set(s, p);
  }
  /** A commit SHA outside question 1: shortened only as above. */
  const sha = (s: string): string => code(prefixes.get(s) ?? s);
  /** A reason core wrote: each full SHA in it shortened as above, in code font. Free text from the ledger is never passed here. */
  const why = (s: string): string => s.replace(/\b[0-9a-f]{40}\b/g, (x) => (prefixes.has(x) ? code(prefixes.get(x)!) : x));
  /** A value from a closed set: verbatim, in code font, and listed under Terms used. */
  const v = (value: string): string => {
    if (terms[value] === undefined) throw new Error(`${renderer}: no term for the value ${JSON.stringify(value)}`);
    used.add(value);
    return `\`${value}\``;
  };
  const out: string[] = [];
  const line = (s = '') => out.push(s);

  /** Question 2's obligations, one section per criterion, parts nested under it, then the link gap. */
  function required(f: RequiredFacts): void {
    let parent: string | null = null;
    for (const o of f.obligations) {
      const p = o.partOf;
      if (p !== null && p.id !== parent) {
        line(`### ${code(p.id)}: ${p.source.system} ${p.source.key}, ${p.source.part}, split into parts${entries([p.ref])}`);
        line();
        linked(p.linked, p.source);
        line(`- Content hash: ${code(p.source.contentHash)}`);
        line('- A person split it into the parts below. Each part needs its own authorization, and it is resolved only when every part is (question 5).');
        line();
      }
      parent = p?.id ?? null;
      line(`${p === null ? '###' : '####'} ${code(o.id)}: ${o.source.system} ${o.source.key}, ${o.source.part}${entries([o.ref])}`);
      line();
      if (o.linked !== null) linked(o.linked, o.source);
      else if (p !== null) line(`- Applies through ${code(p.id)}, which it is part of.`);
      if (o.splitBy !== null) line(`- Split by ${actedBy(o.splitBy.actor, o.splitBy.actorFacts, o.splitBy.runBy)}`);
      else if (o.policy !== null) line(`- From policy ${code(o.policy.id)}, version "${text(o.policy.version)}", through match ${code(o.policy.match.id)}${entries([o.policy.match.ref])}. It needs no link: the policy matched what the change touches.`);
      if (o.supersedes.length > 0) line(`- Supersedes: ${o.supersedes.map((v) => `${code(v.id)} (content hash ${code(v.contentHash)}${entries([v.ref]).replace(' (', ', ').replace(')', '')})`).join(', ')}. Authority belongs to a version, so it doesn't carry over.`);
      line(`- Content hash: ${code(o.source.contentHash)}`);
      line(`- Authority: ${v(o.authority.value)}. ${why(o.authority.why)}${entries(o.authority.support)}`);
      for (const a of o.authorizations) {
        line(`  - ${code(a.id)} by ${code(a.actor)} via "${text(a.via)}", for ${code(a.obligation)}${entries([a.ref])}: ${why(a.why)} Independence of the authorizer: ${v(a.independence.value)}. ${why(a.independence.why)}${entries(a.independence.support)}${declared(a.runBy)}`);
      }
      line(`- Authorizer: ${o.authorizer === null ? 'none recorded.' : `${code(o.authorizer)}.`}`);
      line();
    }
    line(f.linkGap);
    line();
  }

  /** Question 3's evidence, each check's attempts together, and the claims that name no obligation. */
  function evidenceAndClaims(f: Pick<EvidenceAtApprovalFacts, 'evidence' | 'checks' | 'claimsWithoutObligation'>): void {
    line('### Evidence and links');
    line();
    if (f.evidence.length === 0) line('No evidence is recorded.');
    // What every commit status establishes, said once rather than on each post (docs/auditor-report.md, Question 3).
    else if (f.evidence.some((e) => e.run.source === 'status')) {
      line(`The platform doesn't tie a commit status to what produced it: a status is placed on the commit its poster states. Each status below asserts only "${statusAsserts('<state>', '<context>')}", with its own state and context, unless its line gives what it asserts instead.`);
      line();
    }
    // A check with more than one attempt is listed once, where its first recorded attempt is, with its attempts nested (ADR 0007, 2026-10-15 amendment, reruns).
    const checkOf = new Map(f.checks.flatMap((c) => c.attempts.map((id) => [id, c] as const)));
    const listed = new Set<string>();
    const units: CheckUnit[] = [];
    for (const e of f.evidence) {
      const check = checkOf.get(e.id);
      if (check === undefined) units.push({ check: null, attempts: [e] });
      else if (!listed.has(check.attempts[0]!)) {
        listed.add(check.attempts[0]!);
        units.push({ check, attempts: check.attempts.map((id) => f.evidence.find((x) => x.id === id)!) });
      }
    }
    for (const row of checkGroups(units)) {
      const u = row[0]!;
      if (row.length > 1) checkGroup(row);
      else if (u.check === null) evidenceItem(u.attempts[0]!, '');
      else if (folds(u.attempts)) foldedCheck(u.check, u.attempts);
      else {
        line(`- Check "${text(u.check.name)}" (${checkSource(u.check.run)}), ${u.attempts.length} attempts in source-time order:`);
        for (const a of u.attempts) evidenceItem(a, '  ');
      }
    }
    line();
    line('### Claims with no obligation');
    line();
    if (f.claimsWithoutObligation.length === 0) line('None.');
    for (const c of f.claimsWithoutObligation) line(`- ${code(c.id)} by ${c.actor === null ? `an actor that is ${v('unknown')}` : code(c.actor)}: ${v(c.value)}, in "${text(c.where)}", ${time(c.at)}${entries([c.ref])}. The PR must back what it claims, but a claim is not a requirement.`);
    line();
  }

  /** Question 4's author, prompters, and producer-reported participant claims. */
  function who(f: Omit<ApprovalsFacts, 'approvals'>): void {
    line(`- PR author: ${f.author === null ? 'none recorded.' : `${code(f.author)}.`}`);
    const prompters = f.prompters.established.map((p) => (p.actor === null ? "an account the source doesn't name" : code(p.actor)));
    line(`- ${prompters.length > 1 ? 'Prompters' : 'Prompter'}: ${prompters.length === 0 ? 'none established' : prompters.join(', ')}. ${why(f.prompters.why)}${entries(f.prompters.support)}`);
    if (f.participantClaims.length > 0) {
      line('- Producer-reported participant claims, recorded but never establishing:');
      for (const c of f.participantClaims) line(`  - ${code(c.id)} (${v(c.role)}): "${text(c.detail)}"${entries([c.ref])}`);
    }
    line();
  }

  /** One approval's heading and its approver's facts, before whether it stands. */
  function approver(a: Omit<ApprovalsFacts['approvals'][number], 'stands' | 'notStandingBecause' | 'withdrawnAfterMerge'>): void {
    line(`### Approval ${code(a.review)} by ${a.actor === null ? 'an account the platform does not report' : code(a.actor)}${entries([a.ref])}`);
    line();
    // ADR 0005, 2026-10-19 amendment: the platform can name a later head than the reviewer saw.
    const p = a.commitPresence;
    line(p.established ? `- Approved ${sha(a.revision)}, ${time(a.at)}.` : `- GitHub names ${sha(a.revision)} as the commit approved, ${time(a.at)}.`);
    line(`- Commit ${p.established ? 'established' : 'not established'} as present before the approval. ${why(p.why)}${entries(p.support)}`);
    line(`- Human: ${v(a.human.value)}. ${why(a.human.why)}${entries(a.human.support)}`);
    line(`- AI: ${v(a.ai.value)}. ${why(a.ai.why)}${entries(a.ai.support)}`);
    line(`- Independence: ${v(a.independence.value)}. ${why(a.independence.why)}${entries(a.independence.support)}`);
    if (a.laterIndependence !== null) {
      const li = a.laterIndependence;
      line(`- Independence from every participant recorded, including those recorded after the approval: ${v(li.value)}. ${why(li.why)}${entries(li.support)} This doesn't change the approval or its flags, which use the independence recorded with it.`);
    }
    if (a.laterFacts !== null) {
      const lf = a.laterFacts;
      line("- Recorded after the approval, when the governed inputs changed. This doesn't change the approval or its flags, which use the facts recorded before it:");
      line(`  - Human: ${v(lf.human.value)}. ${why(lf.human.why)}${entries(lf.human.support)}`);
      line(`  - AI: ${v(lf.ai.value)}. ${why(lf.ai.why)}${entries(lf.ai.support)}`);
    }
  }

  /** Each split criterion and its parts: partially addressed when some parts are resolved and some aren't (ADR 0006). */
  function splits(sps: UnresolvedFacts['splits']): void {
    for (const sp of sps) {
      line(`### ${code(sp.parent)}, split into ${sp.parts.map(code).join(', ')}${entries([sp.ref])}`);
      line();
      if (sp.partiallyAddressed) line(`- **Partially addressed.** Resolved: ${sp.resolved.map(code).join(', ')}. Unresolved: ${sp.unresolved.map(code).join(', ')}. One part doesn't close the criterion.`);
      else if (sp.unresolved.length === 0) line('- Every part is resolved.');
      else line(`- No part is resolved. Unresolved: ${sp.unresolved.map(code).join(', ')}.`);
      line();
    }
  }

  /** Terms used, and the ledger's head. */
  function ending(ledgerHead: EntryRef): void {
    line('## Terms used');
    line();
    for (const t of [...used].sort()) line(`- \`${t}\`: ${terms[t]}`);
    line();
    line('## Ledger');
    line();
    line(`- Head: entry ${ledgerHead.seq}, hash ${code(ledgerHead.hash)}.`);
    line('- Format: docs/ledger-format.md, version 1. Any JCS and SHA-256 implementation can check the chain.');
    line();
  }

  function answer<F>(a: Answer<F>, gaps: readonly GapFacts[], body: (facts: F) => void): void {
    // ADR 0009: a source the latest run couldn't read may hide what this answer would hold.
    if (gaps.length > 0) {
      line(`Run ${code(gaps[0]!.run)} couldn't read ${gaps.length === 1 ? 'a source' : 'sources'} this answer draws on, so it may be incomplete${entries([gaps[0]!.ref])}:`);
      line();
      for (const g of gaps) line(`- ${code(g.request)}: ${v(g.result)}${g.status === null ? ', no response' : `, HTTP ${g.status}`}. It would have given ${affected(g.affects, sha)}.`);
      line();
    }
    if (a.status === 'stated') body(a.facts);
    else {
      line(`**${a.status === 'unknown' ? 'Unknown' : 'None'}.** ${why(a.reason)}${entries(a.provenance)}`);
      line();
    }
  }

  function snapshot(s: Snapshot): void {
    line(`- Existed: ${items(s.existed)}`);
    line(`- Timing unknown: ${items(s.timingUnknown)}`);
    line();
    table(s.obligations);
    offered(s.obligations, 'snapshot');
  }

  /** Under a table of obligations: the evidence offered for each, with each item's own values, then the sufficiency judgments (ADR 0007). */
  function offered(obligations: Snapshot['obligations'], where: string): void {
    if (obligations.length === 0) return;
    line("Evidence offered for each obligation, with each item's own values at the commit assessed (ADR 0007):");
    line();
    for (const o of obligations) {
      if (o.evidence.length === 0) line(`- ${code(o.obligation)}: none offered.`);
      else line(`- ${code(o.obligation)}:`);
      for (const e of o.evidence) {
        const notes = [
          ...(e.notTrusted === null ? [] : [why(e.notTrusted.why)]),
          ...e.through.map((t) => `Offered through ${code(t.link)}${entries([t.linkRef])}, which names ${code(t.attempt)}, another attempt of the same check.`),
          ...(e.inSet ? ["In the set the row's basis, provenance, and revision describe."] : []),
          ...(e.current ? [] : ["Not current: established as on another commit, so its outcome doesn't count toward the claim."]),
        ];
        line(`  - ${code(e.id)}${entries([e.ref])}: basis ${v(e.basis)}${e.trustRule === null ? '' : ` under trust rule ${code(e.trustRule)}`}, provenance ${v(e.provenance)}, revision ${v(e.revision)}, outcome ${v(e.outcome)}.${notes.map((n) => ` ${n}`).join('')}`);
      }
    }
    line();
    if (obligations.every((o) => o.judgments.length === 0)) return;
    line(`Sufficiency judgments in the ${where}, checked at the commit assessed (ADR 0007):`);
    line();
    for (const o of obligations) {
      line(`- ${code(o.obligation)}:${o.judgments.length === 0 ? ' none.' : ''}`);
      for (const j of o.judgments) line(`  - ${judgment(j)}`);
    }
    line();
  }

  /** A sufficiency judgment, what it states, and why it counts or doesn't (ADR 0007, Sufficiency). */
  function judgment(j: JudgmentFacts): string {
    const confirms = j.value === 'human-confirmed-in-scope';
    const named = j.evidence.length === 0 ? 'naming no evidence' : `naming ${j.evidence.map(code).join(', ')}`;
    const states = confirms
      ? `${j.rule === null ? 'under no sufficiency rule' : `under rule ${code(j.rule)}`}, ${named}, ${j.coversWholeCriterion ? 'stated to cover the whole criterion' : 'not stated to cover the whole criterion'}`
      : named;
    const independence = j.independence === null ? '' : ` Independence of the judge: ${v(j.independence.value)}. ${why(j.independence.why)}${entries(j.independence.support)}`;
    return `${code(j.id)} by ${code(j.actor)}${entries([j.ref])}: ${v(j.value)} for ${code(j.obligation)} at ${sha(j.revision)}, ${states}. Scope: "${text(j.scope)}". Reason: "${text(j.reason)}".${independence}${declared(j.runBy)}${formatOperatorAttestation(j.attestation)} ${why(j.why)}`;
  }

  /** Question 2's policies, whatever its status (ADR 0006, 2026-10-15 amendment). */
  function policiesSection(policies: readonly PolicyFacts[], at: 'merge' | 'head'): void {
    line('### Policies');
    line();
    if (policies.length === 0) line(at === 'merge' ? 'No policy is in force at merge.' : 'No policy is in force.');
    for (const p of policies) {
      line(`- ${code(p.id)}, version "${text(p.version)}": ${v(p.applies.value)}. ${why(p.applies.why)}${entries(p.applies.support)}`);
      for (const m of p.matched) line(`  - Match ${code(m.id)}${entries([m.ref])}: ${sha(m.revision)} changes ${m.paths.map(code).join(', ')}.`);
      if (p.withdrawn !== null) line(`  - Withdrawn: the governed inputs in force ${at === 'merge' ? 'at merge' : 'now'} no longer hold it${entries([p.withdrawn.ref])}. Once matched, its obligation still applies.`);
    }
    line();
  }

  /** One piece of evidence in question 3, with its CI-config statement, poster, retraction, and the links offering it. */
  function evidenceItem(e: EvidenceAtApprovalFacts['evidence'][number], indent: string): void {
    const asserts = assertsShown(e);
    line(`${indent}- ${code(e.id)}${entries([e.ref])}: "${text(e.name)}", outcome ${v(e.outcome)}, ${ranOn(e.ranOn, e.run)}.${asserts === null ? '' : ` Asserts: "${text(asserts)}"`}`);
    if (e.ciConfigEdit !== null) line(`${indent}  - ${ciConfigEdit(e.ciConfigEdit, '')}`);
    if (e.poster !== null) line(`${indent}  - ${poster(e.poster, '')}`);
    if (e.retracted !== null) {
      line(`${indent}  - ${retracted(e.retracted, 'Retracted', `From then on, ${code(e.id)} counts for no obligation. A snapshot taken before the retraction still holds it. A reason is a statement, not evidence.`)}`);
    }
    if (e.links.length === 0) line(`${indent}  - Offered for no obligation: no link names it.`);
    for (const k of e.links) {
      const through = k.attempt === null ? '' : ` through ${code(k.id)}, a link to ${code(k.attempt)}, another attempt of the same check,`;
      line(`${indent}  - Offered for ${code(k.obligation)}${through} via "${text(k.via)}", ${k.actor === null ? 'by nobody the source names' : `by ${code(k.actor)}`}, ${time(k.at)}${entries([k.ref])}.${declared(k.runBy)}`);
      if (k.splitInto.length > 0) line(`${indent}    - ${code(k.obligation)} is split into ${k.splitInto.map(code).join(', ')}, so this link counts for no part.`);
      if (k.retracted !== null) line(`${indent}    - ${retracted(k.retracted, 'Link retracted', `From then on, ${code(e.id)} doesn't count for ${code(k.obligation)}. A reason is a statement, not evidence.`)}`);
    }
  }

  /**
   * A check folds into one line when its attempts differ only in ID, entry, outcome, and a status's state: none is a
   * failure, retracted, or linked, and every other value is the same (docs/auditor-report.md, Question 3). A failure
   * never folds, so it is never read as part of a pass (ADR 0007, any failure wins).
   */
  function folds(attempts: readonly EvidenceAtApprovalFacts['evidence'][number][]): boolean {
    const shared = (e: EvidenceAtApprovalFacts['evidence'][number]) =>
      JSON.stringify([e.name, e.run.source === 'status' ? { ...e.run, state: null } : e.run, e.ranOn, e.ciConfigEdit, e.poster, assertsShown(e)]);
    return attempts.every((e) => e.outcome !== 'failure' && e.retracted === null && e.links.length === 0 && shared(e) === shared(attempts[0]!));
  }

  /** One attempt in a folded check's line: its ID, entry, and outcome, and a status's state where it isn't the outcome's. */
  function attempt(e: EvidenceAtApprovalFacts['evidence'][number]): string {
    return `${code(e.id)}${entries([e.ref])} ${v(e.outcome)}${e.run.source === 'status' && e.run.state !== e.outcome ? ` (state "${e.run.state}")` : ''}`;
  }

  /** A folded check: each attempt by ID, entry, and outcome in source-time order, then the values they share, once. */
  function foldedCheck(check: EvidenceAtApprovalFacts['checks'][number], attempts: readonly EvidenceAtApprovalFacts['evidence'][number][]): void {
    line(`- Check "${text(check.name)}" (${checkSource(check.run)}), ${attempts.length} attempts in source-time order, ending ${v(attempts.at(-1)!.outcome)}: ${attempts.map(attempt).join(', then ')}.`);
    const e = attempts[0]!;
    const asserts = assertsShown(e);
    line(`  - Each ${ranOn(e.ranOn, e.run, 'check')}.${asserts === null ? '' : ` Each asserts: "${text(asserts)}"`}`);
    if (e.ciConfigEdit !== null) line(`  - ${ciConfigEdit(e.ciConfigEdit, ' of each')}`);
    if (e.poster !== null) line(`  - ${poster(e.poster, ' of each')}`);
    line('  - Offered for no obligation: no link names any of them.');
  }

  /**
   * Question 3's checks in groups (docs/auditor-report.md, Question 3): a check that folds, or a lone item with no
   * failure, retraction, or link, goes with the others that share where the platform reports them, where they ran,
   * their CI-config edit line, and their poster, at the first one's place. Anything else is a row of its own.
   */
  function checkGroups(units: readonly CheckUnit[]): CheckUnit[][] {
    const rows: CheckUnit[][] = [];
    const groups = new Map<string, CheckUnit[]>();
    for (const u of units) {
      const e = u.attempts[0]!;
      if (!folds(u.attempts)) {
        rows.push([u]);
        continue;
      }
      const key = JSON.stringify([checkSource(e.run), ranOn(e.ranOn, e.run, 'group'), e.ciConfigEdit, e.poster]);
      const group = groups.get(key);
      if (group !== undefined) group.push(u);
      else {
        const row = [u];
        groups.set(key, row);
        rows.push(row);
      }
    }
    return rows;
  }

  /** Two or more checks in a group: the values they share, once, then a line for each check with its attempts. */
  function checkGroup(units: readonly CheckUnit[]): void {
    const e = units[0]!.attempts[0]!;
    line(`- ${units.length} checks (${checkSource(e.run)}), none with a failure, retraction, or link:`);
    line(`  - Each ${ranOn(e.ranOn, e.run, 'group')}.`);
    if (e.ciConfigEdit !== null) line(`  - ${ciConfigEdit(e.ciConfigEdit, ' of each')}`);
    if (e.poster !== null) line(`  - ${poster(e.poster, ' of each')}`);
    line('  - Offered for no obligation: no link names any of them.');
    for (const u of units) {
      const a = u.attempts;
      const first = a[0]!;
      const name = u.check?.name ?? first.name;
      const context = first.run.source === 'status' && first.run.context !== name ? ` (context "${text(first.run.context)}")` : '';
      const asserts = assertsShown(first);
      const attempts = a.length === 1 ? `: ${attempt(first)}` : `, ${a.length} attempts in source-time order, ending ${v(a.at(-1)!.outcome)}: ${a.map(attempt).join(', then ')}`;
      line(`  - Check "${text(name)}"${context}${attempts}.${asserts === null ? '' : ` ${a.length === 1 ? 'Asserts' : 'Each asserts'}: "${text(asserts)}"`}`);
    }
  }

  function ciConfigEdit(c: CiConfigEdit, of: string): string {
    return `CI-config edit${of}${c.entries.length === 0 ? '' : `, reading CI-config ${c.entries.length === 1 ? 'entry' : 'entries'} ${c.entries.map(code).join(', ')}`}: ${v(c.value)}. ${why(c.why)}${entries(c.support)}`;
  }

  function poster(p: PosterFacts, of: string): string {
    return `Poster${of}: ${p.actor === null ? 'none the platform reports' : code(p.actor)}. ${why(p.why)}${entries(p.support)}`;
  }

  /** What makes a check's attempts one check, as the platform reports it (ADR 0007, 2026-10-15 amendment, reruns). */
  function checkSource(run: Run): string {
    switch (run.source) {
      case 'actions':
        return `GitHub Actions, check suite ${run.suite ?? 'unknown'}`;
      case 'app-check-run':
        return `check runs another app attached, check suite ${run.suite ?? 'unknown'}`;
      case 'status':
        return `commit statuses on ${sha(run.sha)}`;
      case 'evidence-bundle':
        return run.sha === null ? 'local evidence bundle' : `local evidence bundle on ${sha(run.sha)}`;
      case 'none':
        return 'no platform run';
      default:
        return assertNever(run);
    }
  }

  /**
   * Where a run is placed, and the platform's report it is placed from (ADR 0007, Where evidence ran). For a folded
   * check, without a status's state, which its line gives per attempt; for a group of checks, without its context
   * either, which each check's line gives.
   */
  function ranOn(r: RanOn, run: Run, of: 'item' | 'check' | 'group' = 'item'): string {
    const how =
      run.source === 'actions'
        ? run.event === null
          ? "a GitHub Actions run whose trigger isn't recorded"
          : `a GitHub Actions ${code(run.event)} run`
        : run.source === 'app-check-run'
          ? 'a check run another app attached to that commit'
          : run.source === 'status'
            ? of === 'group'
              ? 'a commit status'
              : of === 'check'
                ? `a commit status with context "${text(run.context)}"`
                : `a commit status with context "${text(run.context)}" and state "${run.state}"`
            : run.source === 'evidence-bundle'
              ? `a local ${run.bundleSchema} bundle (build ${run.buildState})`
              : 'no platform run';
    switch (r.basis) {
      case 'platform-reported':
        return `ran on ${sha(r.sha)} (${how})`;
      case 'merge-of-head':
        return `ran on a merge of ${sha(r.head)} into the base at the run's start, which the platform doesn't keep (${how})`;
      case 'poster-stated':
        return `ran on ${sha(r.sha)}, as its poster states (${how})`;
      case 'mismatch-stated':
        return `ran on a build that changed mid-run (${how})`;
      case 'unknown':
        return run.source === 'actions'
          ? `on a commit that is ${v('unknown')} (${how}, reported on ${sha(run.sha)}: Fieldstation doesn't place this trigger on a commit)`
          : `on a commit that is ${v('unknown')} (${how})`;
      default:
        return assertNever(r);
    }
  }

  /** One item after the merge, on a line of its own. Evidence says what it is, its outcome, and the commit it ran on. */
  function afterMergeItem(i: AfterMergeItem, landed: string | null): string {
    const what = `${kindName[i.kind]} ${code(i.id)}${entries([i.ref])}, ${time(i.at)}, ${v(i.timing)} against the merge`;
    const by = i.actor === null || i.actorFacts === null ? declared(i.runBy) : ` ${actedBy(i.actor, i.actorFacts, i.runBy)}`;
    if (i.evidence !== null) return `${what}: ${evidenceNoun[i.evidence.kind][0]}, outcome ${v(i.evidence.outcome)}${state(i.evidence.outcome, i.evidence.run)}, ${placed(i.evidence.ranOn, false, landed)}.`;
    if (i.retracts !== null) return `${what}. It retracts ${code(i.retracts.id)}, which ${i.retracts.countedAtMerge ? 'counted at merge and still does: a retraction after the merge doesn\'t reach back' : "didn't count at merge"}. Reason: "${text(i.retracts.reason)}"${by}`;
    if (i.reviewState !== null) return `${what}: ${v(i.reviewState)}. It doesn't stand at merge, and doesn't withdraw an approval that does.`;
    return `${what}.${by}`;
  }

  /**
   * Question 5's After the merge (R4). Evidence that isn't a failure is grouped with the evidence that shares its kind,
   * commit, timing against the merge, and time basis, at the place of the group's first item. A group of two or more
   * is one line, with its counts per outcome and every entry. A failure, a lone item, and every other kind keep a line
   * of their own.
   */
  function afterMergeLines(xs: readonly AfterMergeItem[], landed: string | null): string[] {
    type Group = { readonly items: AfterMergeItem[] };
    const rows: (AfterMergeItem | Group)[] = [];
    const groups = new Map<string, Group>();
    for (const i of xs) {
      if (i.evidence === null || i.evidence.outcome === 'failure') {
        rows.push(i);
        continue;
      }
      const key = JSON.stringify([i.evidence.kind, i.evidence.ranOn, i.timing, i.at.basis, i.at.basis === 'platform-recorded' ? i.at.clock : null]);
      const g = groups.get(key);
      if (g !== undefined) g.items.push(i);
      else {
        const first = { items: [i] };
        groups.set(key, first);
        rows.push(first);
      }
    }
    return rows.map((r) => {
      if (!('items' in r)) return afterMergeItem(r, landed);
      if (r.items.length === 1) return afterMergeItem(r.items[0]!, landed);
      const e = r.items[0]!.evidence!;
      const refs = r.items.map((i) => ({ id: i.id, ref: i.ref, outcome: i.evidence!.outcome, run: i.evidence!.run }));
      return `${r.items.length} ${evidenceNoun[e.kind][1]} ${placed(e.ranOn, true, landed)}, ${span(r.items.map((i) => i.at))}, ${v(r.items[0]!.timing)} against the merge: ${outcomes(refs)}.`;
    });
  }

  /** The times of items that share a time basis: one time, or the earliest and the latest. */
  function span(ats: readonly SourceTime[]): string {
    const at = ats[0]!;
    if (at.basis === 'unknown') return time(at);
    const times = [...new Set(ats.flatMap((a) => (a.basis === 'unknown' ? [] : [a.time])))].sort((a, b) => (utcSeconds(a) ?? Infinity) - (utcSeconds(b) ?? Infinity));
    if (times.length === 1) return time(at);
    return `from ${times[0]} to ${times.at(-1)}, ${v(at.basis)}${at.basis === 'platform-recorded' ? ` on ${at.clock === 'github' ? "GitHub's" : "Jira's"} clock` : ''}`;
  }

  /** The commit evidence ran on, briefly, for a line that groups it. Its own line in question 3 says how the platform reported it. */
  function placed(r: RanOn, plural: boolean, landed: string | null): string {
    const which = (x: string) => `${sha(x)}${x === landed ? ' (the landed commit)' : ''}`;
    switch (r.basis) {
      case 'platform-reported':
        return `on ${which(r.sha)}`;
      case 'poster-stated':
        return `on ${which(r.sha)}, as ${plural ? 'their posters state' : 'its poster states'}`;
      case 'merge-of-head':
        return `on ${plural ? 'merges' : 'a merge'} of ${sha(r.head)} into the base`;
      case 'mismatch-stated':
        return 'on a build that changed mid-run';
      case 'unknown':
        return `on a commit that is ${v('unknown')}`;
      default:
        return assertNever(r);
    }
  }

  /** A status's state, where the outcome alone doesn't give it: a `pending` post is `other`, and `error` is a failure. */
  function state(outcome: EvidenceItem['outcome'], run: Run): string {
    return run.source === 'status' && outcome !== 'success' ? ` (state "${run.state}")` : '';
  }

  /**
   * Evidence written as counts per outcome, each with its entries in runs (R4), in the order each outcome first
   * appears. A failure is never counted: it is named, with its entry, so a group never reads as a pass over it. A
   * lone item is named too, as in question 5.
   */
  function outcomes(xs: readonly OutcomeRef[]): string {
    const rows: (OutcomeRef | OutcomeRef[])[] = [];
    const groups = new Map<string, OutcomeRef[]>();
    for (const x of xs) {
      if (x.outcome === 'failure') {
        rows.push(x);
        continue;
      }
      const key = `${x.outcome}${state(x.outcome, x.run)}`;
      const g = groups.get(key);
      if (g !== undefined) g.push(x);
      else {
        groups.set(key, [x]);
        rows.push(groups.get(key)!);
      }
    }
    return rows
      .flatMap((r) => (Array.isArray(r) && r.length > 1 ? [`${r.length} ${v(r[0]!.outcome)}${state(r[0]!.outcome, r[0]!.run)} (${entryRuns(r.map((x) => x.ref))})`] : (Array.isArray(r) ? r : [r]).map((x) => `${code(x.id)}${entries([x.ref])} ${v(x.outcome)}${state(x.outcome, x.run)}`)))
      .join('; ');
  }

  function table(states: readonly ObligationState[], empty = 'No obligation is recorded.'): void {
    if (states.length === 0) {
      line(empty);
      line();
      return;
    }
    line('| Obligation | Authority | Claim | Basis | Provenance | Revision | Sufficiency | Label (derived) |');
    line('|---|---|---|---|---|---|---|---|');
    for (const s of states) {
      const d = s.dimensions;
      line(`| ${code(s.obligation)} | ${v(d.authority)} | ${v(d.claim)} | ${v(d.basis)} | ${v(d.provenance)} | ${v(d.revision)} | ${v(d.sufficiency)} | ${v(s.label)} |`);
    }
    line();
  }

  function linked(l: LinkFacts | null, source: { readonly system: string; readonly key: string }): void {
    if (l === null) return;
    line(`- Linked: the change links ${source.system} ${source.key} via "${text(l.via)}", ${l.actor === null ? 'by nobody the source names' : `by ${code(l.actor)}`}, ${time(l.at)}${entries([l.ref])}.`);
    if (l.removed !== null) line(`  - ${retracted(l.removed, 'Unlinked', "Its obligations still apply: removing a link doesn't remove a requirement.")}`);
  }

  /** A retraction, what follows from it, then who made it (ADR 0011). */
  function retracted(r: RecordedRetraction, what: string, consequence: string): string {
    if (r.actor === null || r.actorFacts === null) {
      return `${what} by Fieldstation, as no one's act, when a run read the place again (${code(r.id)}), ${time(r.at)}${entries([r.ref])}. Reason: "${text(r.reason)}" ${consequence}`;
    }
    return `${what} by ${code(r.actor)} (${code(r.id)}), ${time(r.at)}${entries([r.ref])}. Reason: "${text(r.reason)}" ${consequence} ${actedBy(r.actor, r.actorFacts, r.runBy)}`;
  }

  /**
   * Who ran the operator command that recorded an act, as the operator declared it (ADR 0011, 2026-10-20 amendment), with
   * a leading space; nothing for an item no operator step recorded. `unknown` says why, and is never read as a person.
   */
  function declared(runBy: RunByFacts | null): string {
    if (runBy === null) return '';
    return runBy === 'unknown' ? ` Run by ${v('unknown')}: no declaration is recorded, as for any act recorded before Fieldstation asked for one.` : ` Run by ${v(runBy)}, as the operator declared it.`;
  }

  /**
   * Who made an act the report states rather than gates (ADR 0011): their human and AI facts as recorded before it,
   * once when both have the same reason, their independence from the participants recorded before it, with the
   * value from every participant beside it when that differs, and who ran the command, as declared.
   */
  function actedBy(actor: string, f: ActorFacts, runBy: RunByFacts | null): string {
    const together = f.human.why === f.ai.why && entries(f.human.support) === entries(f.ai.support);
    const facts = together
      ? `human ${v(f.human.value)}, AI ${v(f.ai.value)}. ${why(f.human.why)}${entries(f.human.support)}`
      : `human ${v(f.human.value)}. ${why(f.human.why)}${entries(f.human.support)} AI ${v(f.ai.value)}. ${why(f.ai.why)}${entries(f.ai.support)}`;
    const li = f.laterIndependence;
    const later = li === null ? '' : ` Independence from every participant recorded, including those recorded after the act: ${v(li.value)}. ${why(li.why)}${entries(li.support)}`;
    return `${code(actor)}: ${facts} Independence: ${v(f.independence.value)}. ${why(f.independence.why)}${entries(f.independence.support)}${later}${declared(runBy)}`;
  }

  function time(at: SourceTime): string {
    switch (at.basis) {
      case 'platform-recorded':
        return `at ${at.time}, ${v(at.basis)} on ${at.clock === 'github' ? "GitHub's" : "Jira's"} clock`;
      case 'pilotbook-recorded':
      case 'producer-reported':
        return `at ${at.time}, ${v(at.basis)}`;
      case 'pilotbook-seen':
        return `no later than ${at.time}, ${v(at.basis)}`;
      default:
        return `at a time that is ${v('unknown')}`;
    }
  }

  return { out, line, v, sha, why, answer, snapshot, offered, judgment, policiesSection, evidenceItem, afterMergeLines, outcomes, table, linked, retracted, actedBy, time, required, evidenceAndClaims, who, approver, splits, ending };
}


/** Each kind of evidence, with its article, and in the plural, for a line that groups it. */
const evidenceNoun: Record<EvidenceItem['kind'], readonly [string, string]> = {
  'check-run': ['a check run', 'check runs'],
  'commit-status': ['a commit status', 'commit statuses'],
  artifact: ['an artifact', 'artifacts'],
};

export const kindName: Record<AfterMergeItem['kind'], string> = {
  authorization: 'Authorization',
  claim: 'Claim',
  evidence: 'Evidence',
  link: 'Link',
  sufficiency: 'Sufficiency judgment',
  'risk-accepted': 'Risk acceptance',
  correction: 'Correction',
  obligation: 'Obligation version',
  review: 'Review',
};

export const noticeTitle: Record<Notice['id'], string> = {
  'not-audit-grade': 'Not audit-grade.',
  'governed-inputs-operator-supplied': 'Governed inputs supplied by the operator.',
  'trust-rules-tenant-statement': "Trusted runners on the tenant's statement.",
  'ci-config-tenant-statement': "CI-config paths on the tenant's statement.",
  'unreached-sources': "Sources Fieldstation couldn't read.",
  'ledger-errors': 'Ledger errors.',
};

/** What an unread source would have given, with its commit written by the report's own `sha`. */
export function affected(a: Affects, sha: (s: string) => string): string {
  switch (a.kind) {
    case 'pr':
      return 'the PR itself';
    case 'reviews':
      return "the PR's reviews";
    case 'participants':
      return "the PR's participants";
    case 'merge':
      return "the PR's merge";
    case 'evidence':
      return `the evidence on ${sha(a.sha)}`;
    case 'changed-paths':
      return `the paths ${sha(a.sha)} changes`;
    case 'commit':
      return `the commit ${sha(a.sha)}`;
    default:
      return assertNever(a);
  }
}

/** What the GitHub mapping records a commit status as asserting. */
function statusAsserts(state: string, context: string): string {
  return `Posted ${state} for context "${context}"`;
}

/** What an item asserts, unless it is a commit status asserting only its post, which question 3 states once. */
function assertsShown(e: EvidenceAtApprovalFacts['evidence'][number]): string | null {
  return e.run.source === 'status' && e.asserts === statusAsserts(e.run.state, e.run.context) ? null : e.asserts;
}

export function code(s: string): string {
  return `\`${s}\``;
}

export function formatCommitSignature(sig: CommitVerification): string {
  if (sig.verified === true) return `signature ${code('verified')} (${code(sig.reason)})`;
  if (sig.verified === false) return `signature ${code('unverified')} (${code(sig.reason)})`;
  return `signature ${code('unknown')}`;
}

export function formatOperatorAttestation(att: OperatorAttestation | undefined): string {
  if (att === undefined) return '';
  const who = att.principal === null ? '' : `, principal ${code(att.principal)}`;
  return ` SSH attestation: ${code(att.status)} (${code(att.verifiedBy)}, ${code(att.keyFingerprint)}${who}).`;
}

export function text(s: string): string {
  return s.replace(/\s*\n\s*/g, ' ');
}

/** A snapshot's list of items: none, a lone item by its ID, or a count with its entries (ADR 0014, 2026-10-19 amendment, counts). */
export function items(xs: readonly ItemRef[]): string {
  return xs.length === 0 ? 'none.' : xs.length === 1 ? `${code(xs[0]!.id)} (entry ${xs[0]!.ref.seq}).` : `${xs.length} items (${entryRuns(xs.map((i) => i.ref))}).`;
}

/** " (entries 4–6, 9)": every entry a fact rests on, as runs (below), or nothing when there is none. */
export function entries(refs: readonly EntryRef[]): string {
  return refs.length === 0 ? '' : ` (${entryRuns(refs)})`;
}

/**
 * "entries 13–14, 16–24, 30": every entry, with a dash only between consecutive numbers, so each entry cited is one
 * of the refs and each ref is cited. Every citation uses it, and a group written as a count (ADR 0014, 2026-10-19
 * amendment, counts) cites its entries this way.
 */
export function entryRuns(refs: readonly EntryRef[]): string {
  const seqs = [...new Set(refs.map((r) => r.seq))].sort((a, b) => a - b);
  const runs: string[] = [];
  for (let i = 0; i < seqs.length; ) {
    let j = i;
    while (j + 1 < seqs.length && seqs[j + 1] === seqs[j]! + 1) j++;
    runs.push(j === i ? `${seqs[i]}` : `${seqs[i]}–${seqs[j]}`);
    i = j + 1;
  }
  return `${seqs.length === 1 ? 'entry' : 'entries'} ${runs.join(', ')}`;
}
