import type { EvidenceItem, TrustRule } from '../input/collected.ts';
import type { TypedEntry } from './entries.ts';

// ADR 0007, Evidence basis and trusted checks: whether a piece of evidence meets a
// trust rule. The writer uses it to pick the rule it records; the derivation and the
// reader use it to recheck a recorded rule against the entry's own fields.

/** What the conditions read: the evidence's kind, name, and producer. */
export type TrustSubject = { readonly kind: EvidenceItem['kind']; readonly name: string; readonly producer: EvidenceItem['producer'] };

/**
 * Conditions 2 to 4: the platform identifies the producer as the rule's app, the evidence is a check run
 * with the rule's check name, and its runner isn't a repo workflow, whatever the rule says. Condition 1,
 * a rule in force when the evidence was recorded, is the writer's: it matches only the rules in force.
 */
export function meetsTrustRule(e: TrustSubject, rule: TrustRule): boolean {
  return (
    e.producer.identifiedBy === 'platform' &&
    e.producer.name === rule.app &&
    e.kind === 'check-run' &&
    e.name === rule.check &&
    e.producer.runner !== 'repo-workflow'
  );
}

/** The first rule, in governed order, that the evidence meets; null if none. */
export function trustRuleFor(e: TrustSubject, rules: readonly TrustRule[]): TrustRule | null {
  return rules.find((r) => meetsTrustRule(e, r)) ?? null;
}

/** Whether an evidence entry meets the trust rule it records, rechecked from its own fields. */
export function meetsRecordedRule(e: TypedEntry<'evidence'>): boolean {
  return e.trustRule !== null && meetsTrustRule({ kind: e.evidenceKind, name: e.name, producer: e.producer }, e.trustRule);
}

/**
 * Why an evidence entry isn't trusted, by ADR 0007's conditions: `no-rule` (1), `producer-not-platform` and
 * `other-app` (2), `not-check-run` and `other-check` (3), `repo-workflow` (4).
 */
export const trustConditions = ['no-rule', 'producer-not-platform', 'other-app', 'not-check-run', 'other-check', 'repo-workflow'] as const;
export type TrustCondition = (typeof trustConditions)[number];

/**
 * The conditions an evidence entry misses, from its own fields; empty exactly when it meets its recorded rule.
 * With no rule recorded, it lists what no rule could meet, or `no-rule` alone when that is nothing: the
 * `governance` entry pins only hashes, so a reader can't say which rules were in force or whether one came later.
 */
export function unmetTrustConditions(e: TypedEntry<'evidence'>): TrustCondition[] {
  const rule = e.trustRule;
  const unmet: TrustCondition[] = [];
  if (e.producer.identifiedBy !== 'platform') unmet.push('producer-not-platform');
  else if (rule !== null && e.producer.name !== rule.app) unmet.push('other-app');
  if (e.evidenceKind !== 'check-run') unmet.push('not-check-run');
  else if (rule !== null && e.name !== rule.check) unmet.push('other-check');
  if (e.producer.runner === 'repo-workflow') unmet.push('repo-workflow');
  return rule === null && unmet.length === 0 ? ['no-rule'] : unmet;
}
