import { isCiVerifiedEvidenceBundle, leastConfident, ownValues } from './derive.ts';
import { independenceOf } from './independence.ts';
import type { Ref, SupportedDimensions, TypedEntry } from './entries.ts';
import { canonicalize } from './jcs.ts';
import type { LedgerEntry } from './ledger.ts';
import { ranOnOf, revisionOf } from './ran-on.ts';
import { declaredRunBy } from './run-by.ts';
import { meetsRecordedRule } from './trust.ts';

// ADR 0003, Support for dimension values: each value that asserts something must
// cite the entries that justify it. The writer refuses an entry that lacks its
// support; a reader reports it as invalid and never upgrades or downgrades it.
// This checks the table in ADR 0003, as ADR 0006 amends it, and that every
// reference resolves.

/** Problems with one obligation's supported dimensions, assessed at `sha`. Empty when supported. */
export function supportProblems(d: SupportedDimensions, sha: string, entries: readonly LedgerEntry[]): string[] {
  const problems: string[] = [];
  const cited = (name: keyof SupportedDimensions): TypedEntry[] => {
    const out: TypedEntry[] = [];
    for (const r of d[name].support as readonly Ref[]) {
      const e = entries[r.seq];
      if (e === undefined || e.hash !== r.hash) problems.push(`${name}: support ${r.seq} doesn't resolve to an entry with hash ${r.hash}`);
      else out.push(e as unknown as TypedEntry);
    }
    return out;
  };
  const kinds = <K extends TypedEntry['kind']>(xs: readonly TypedEntry[], kind: K) => xs.filter((e): e is TypedEntry<K> => e.kind === kind);
  const actorIn = (xs: readonly TypedEntry[], id: string) => kinds(xs, 'actor').find((a) => a.id === id);

  // ADR 0006, Authorization: a governed rule, the version's content hash, the governed inputs in force,
  // and an authorizer whose human fact is yes and who holds the rule's role; through the operator route, also
  // declared run by a person (ADR 0011, 2026-10-20 amendment). Independence can't be shown by what is cited,
  // since it rests on what isn't recorded; the writer checks it.
  const authority = cited('authority');
  // ADR 0006, Policies: the obligation, the match that created it for the same text, the governance entry
  // it cites holding that policy and version, and the changed paths it matched.
  if (d.authority.value === 'approved-policy') {
    const ok = kinds(authority, 'obligation').some((o) =>
      kinds(authority, 'policy-match').some(
        (m) =>
          o.match !== null &&
          o.match.ref.seq === m.seq &&
          m.policy.contentHash === o.source.contentHash &&
          kinds(authority, 'governance').some((g) => g.seq === m.governance.seq && g.hash === m.governance.hash && g.policies.some((p) => p.id === m.policy.id && p.version === m.policy.version)) &&
          kinds(authority, 'changed-paths').some((c) => c.seq === m.changedPaths.ref.seq && c.revision === m.revision),
      ),
    );
    if (!ok) problems.push('authority: approved-policy needs the obligation, the policy match that created it for its text, the governance entry holding that policy, and the changed paths it matched');
  }
  if (d.authority.value === 'approved-requirement') {
    const obligations = kinds(authority, 'obligation');
    const auth = kinds(authority, 'authorization').find((a) => {
      const actor = actorIn(authority, a.actor);
      return (
        a.rule !== null &&
        a.contentHashMatches &&
        obligations.some((o) => o.id === a.obligation) &&
        kinds(authority, 'governance').some((g) => g.seq === a.governance.seq && g.hash === a.governance.hash) &&
        actor !== undefined &&
        actor.human.value === 'yes' &&
        (a.rule.role === null || actor.roles.includes(a.rule.role)) &&
        (a.via !== 'operator' || declaredRunBy(a) === 'person')
      );
    });
    if (auth === undefined) {
      problems.push(`authority: ${d.authority.value} needs an authorization of the obligation's content hash by a governed rule, the governance entry in force, and an authorizer whose human fact is yes and who holds the rule's role, declared run by a person through the operator route`);
    }
    if (obligations.length === 0) problems.push(`authority: ${d.authority.value} needs the obligation and its content hash`);
  }

  cited('claim');
  const basis = cited('basis');
  // ADR 0007, Evidence basis and trusted checks: each item cited records a trust rule it meets, and the governance
  // entry in force when it was recorded is cited. That entry pins only a hash of the rules, so a reader can't
  // check from the ledger that the rule recorded was among them; the writer matched it against the rules in force.
  if (d.basis.value === 'approved-trusted-check-result') {
    const items = kinds(basis, 'evidence');
    const governed = (e: TypedEntry<'evidence'>) => kinds(basis, 'governance').some((g) => g.seq === e.governance.seq && g.hash === e.governance.hash);
    if (items.length === 0 || items.some((e) => !meetsRecordedRule(e) || !governed(e))) {
      problems.push('basis: approved-trusted-check-result needs evidence that meets the trust rule it records, and the governance entry in force when it was recorded');
    }
  }

  const provenance = cited('provenance');
  if (
    d.provenance.value === 'established' &&
    !kinds(provenance, 'evidence').some((e) => e.producer.identifiedBy === 'platform' || isCiVerifiedEvidenceBundle(e, sha))
  ) {
    problems.push('provenance: established needs evidence whose producer the platform identifies or a CI-verified SSH attestation for the served assessed commit');
  }

  const revision = cited('revision');
  if (d.revision.value === 'match-established' || d.revision.value === 'mismatch-established') {
    const match = d.revision.value === 'match-established';
    if (!kinds(revision, 'revision').some((r) => r.sha === sha)) problems.push(`revision: ${d.revision.value} needs the assessed commit ${sha}`);
    // ADR 0007: the value is the item's own, by commit, and its ranOn must be what its recorded run places it on.
    if (!kinds(revision, 'evidence').some((e) => canonicalize(e.ranOn) === canonicalize(ranOnOf(e.run)) && revisionOf(e.ranOn, sha) === d.revision.value)) {
      problems.push(
        match
          ? `revision: match-established needs evidence whose platform-reported commit is ${sha}`
          : `revision: mismatch-established needs evidence whose platform-reported commit, merged head, or poster-stated commit is not ${sha}`,
      );
    }
  }

  // ADR 0007: basis, provenance, and revision describe one coherent set of evidence. They cite the same
  // evidence, and provenance and revision are the least confident of its items' own values.
  const evidenceSeqs = (xs: readonly TypedEntry[]) => kinds(xs, 'evidence').map((e) => e.seq).sort((a, b) => a - b).join(',');
  const set = kinds(basis, 'evidence');
  if (set.length > 0) {
    if (evidenceSeqs(provenance) !== evidenceSeqs(basis) || evidenceSeqs(revision) !== evidenceSeqs(basis)) {
      problems.push('basis, provenance, and revision must cite the same evidence: one coherent set (ADR 0007)');
    } else {
      const least = leastConfident(set.map((e) => ownValues(e, sha)));
      if (d.basis.value !== least.basis) problems.push(`basis: ${d.basis.value}, but the evidence cited gives ${least.basis}`);
      if (d.provenance.value !== least.provenance) problems.push(`provenance: ${d.provenance.value}, but the evidence cited gives ${least.provenance}`);
      if (d.revision.value !== least.revision) problems.push(`revision: ${d.revision.value}, but the evidence cited gives ${least.revision}`);
    }
  }

  // ADR 0007, Sufficiency: a confirmation by a governed rule, for this commit, naming offered evidence and the
  // whole criterion, from a judge whose human fact is yes, who holds the rule's role and whom the cited
  // participants don't show to be the author or an established prompter.
  const sufficiency = cited('sufficiency');
  if (d.sufficiency.value === 'human-confirmed-in-scope' || d.sufficiency.value === 'insufficient') {
    const value = d.sufficiency.value;
    const judgment = kinds(sufficiency, 'sufficiency').find((j) => j.value === value && j.revision === sha && j.reason !== '' && j.scope !== '');
    const actor = judgment === undefined ? undefined : actorIn(sufficiency, judgment.actor);
    if (judgment === undefined || actor === undefined) problems.push(`sufficiency: ${value} needs the judgment for ${sha}, its scope and reason, and the judging actor`);
    else if (value === 'human-confirmed-in-scope') {
      const named = kinds(sufficiency, 'evidence').filter((e) => judgment.evidence.some((n) => n.ref.seq === e.seq && n.ref.hash === e.hash));
      if (actor.human.value !== 'yes') problems.push(`sufficiency: human-confirmed-in-scope needs an actor whose human fact is yes, not ${actor.human.value}`);
      // ADR 0011, 2026-10-20 amendment: an agent's confirmation, or one with no declaration, counts for nothing.
      const runBy = declaredRunBy(judgment);
      if (runBy !== 'person') problems.push(`sufficiency: human-confirmed-in-scope needs a judgment whose operator declared that a person ran the command, not ${runBy ?? 'no operator step'}`);
      if (
        judgment.rule === null ||
        (judgment.rule.role !== null && !actor.roles.includes(judgment.rule.role)) ||
        !kinds(sufficiency, 'governance').some((g) => g.seq === judgment.governance.seq && g.hash === judgment.governance.hash) ||
        !judgment.coversWholeCriterion ||
        named.length === 0
      ) {
        problems.push("sufficiency: human-confirmed-in-scope needs a governed sufficiency rule whose role the judge holds, the governance entry in force, a statement that it covers the whole criterion, and the evidence it names");
      }
      if (independenceOf(kinds(sufficiency, 'participant'), actor.id, 'judge').value === 'not-independent') {
        problems.push(`sufficiency: human-confirmed-in-scope from ${actor.id}, whom the cited participants show is not independent of the change`);
      }
      // The coherent set is the evidence the confirmation names (ADR 0007).
      if (set.some((e) => !named.some((n) => n.seq === e.seq))) problems.push('basis, provenance, and revision must describe the evidence the confirmation names (ADR 0007)');
    }
  }
  return problems;
}
