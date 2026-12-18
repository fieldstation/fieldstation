import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput, EvidenceItem, TrustRule } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { SupportedDimensions, TypedEntry } from '../src/ledger/entries.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { supportProblems } from '../src/ledger/support.ts';
import { auditorReport } from '../src/report/auditor-report.ts';
import { renderAuditorReport } from '../src/report/render.ts';
import { summaryLabel } from '../src/evidence/summary-label.ts';
import { A, evidence, evidenceLink, gh, mutable, pb, workedInput } from './input-builder.ts';

// ADR 0007, Evidence basis and trusted checks: an item is an approved trusted check
// result only under a trust rule in force when it was recorded, from the app the rule
// names (identified by the platform), as a check run with the rule's check name, on a
// runner that isn't a repo workflow. Otherwise it is an artifact with a claim.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const build = (input: CollectedInput) => buildLedger(input, { sha256Hex, recordedBy: 'pilotbook-core-test' });
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const values = (d: SupportedDimensions) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.value])) as Record<keyof SupportedDimensions, string>;

const RULE: TrustRule = { id: 'tr-1', app: 'qa-runner', check: 'checkout-e2e', statement: 'qa-runner runs on hosts the acme/pay repository has no access to.' };

/** ev-1 as an external app's check run on the head A, meeting every condition unless changed. */
function trustedRun(over: Record<string, unknown> = {}): EvidenceItem {
  return {
    ...evidence('ev-1', A, gh('10:10:00'), { source: 'app-check-run', sha: A, suite: null }),
    name: 'checkout-e2e',
    producer: { identifiedBy: 'platform' as const, name: 'qa-runner', runner: 'external' as const },
    ...over,
  } as EvidenceItem;
}

/** A confirmation of ob-1 at A by act-3, a rostered human, naming `named`. */
const confirmation = (named: readonly string[]) => ({
  type: 'sufficiency',
  id: 'su-1',
  obligation: 'ob-1',
  actor: 'act-3',
  value: 'human-confirmed-in-scope',
  scope: 'The checkout-e2e run covers criterion 2.',
  revision: A,
  reason: 'Read the run.',
  evidence: named,
  coversWholeCriterion: true,
  at: pb('10:31:00'),
});

/**
 * The worked example with ev-1 replaced by `run` (offered for ob-1), trust rule tr-1 in force, and act-3 a rostered
 * human under a sufficiency rule with no role. `judge` adds a confirmation naming those IDs. `change` edits the input last.
 */
function graded(run: EvidenceItem = trustedRun(), { judge, change = () => {} }: { judge?: readonly string[]; change?: (input: any) => void } = {}) {
  const input = mutable(workedInput());
  input.tenant.governed.trustRules = [RULE];
  input.tenant.governed.roster = [{ actor: 'act-3', human: 'yes', ai: 'no', roles: [] }];
  input.tenant.governed.sufficiencyRules = [{ id: 'sr-1', role: null }];
  input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-3', account: 'user', app: null });
  input.steps[1].found = [run, evidenceLink('ev-1', run.at), ...input.steps[1].found.slice(2)];
  if (judge !== undefined) input.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:31:00Z', found: [confirmation(judge)] });
  change(input);
  const checked = validateCollectedInput(input);
  assert.ok(checked.ok, checked.ok ? '' : JSON.stringify(checked.problems));
  const ledger = build(input);
  const assessment = typed(ledger).filter((e): e is TypedEntry<'assessment'> => e.kind === 'assessment' && e.obligation.id === 'ob-1').at(-1)!;
  const entry = typed(ledger).find((e): e is TypedEntry<'evidence'> => e.kind === 'evidence' && e.id === 'ev-1')!;
  const dims = values(assessment.dimensions);
  return { ledger, entry, dims, label: summaryLabel(dims as never), assessment, report: auditorReport(ledger) };
}

describe('when a check is trusted (ADR 0007, Evidence basis and trusted checks)', () => {
  test('a check run from the rule\'s app, with its check name, on a runner that isn\'t a repo workflow, is an approved trusted check result', () => {
    const g = graded();
    assert.deepEqual(g.entry.trustRule, RULE);
    assert.equal(g.ledger.entries[g.entry.governance.seq]!.kind, 'governance');
    assert.equal(g.dims.basis, 'approved-trusted-check-result');
    assert.equal(g.dims.provenance, 'established');
    assert.equal(g.dims.revision, 'match-established');
  });

  test('a trust rule needs to be in force when the evidence is recorded', () => {
    const none = graded(trustedRun(), { change: (i) => { i.tenant.governed.trustRules = []; } });
    assert.equal(none.entry.trustRule, null);
    assert.equal(none.dims.basis, 'artifact-with-claim');
  });

  test("a trust rule added later doesn't upgrade earlier evidence", () => {
    const later = graded(trustedRun(), {
      change: (i) => {
        const governed = structuredClone(i.tenant.governed);
        i.tenant.governed.trustRules = [];
        i.steps.splice(2, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:35:00Z', governed: { ...governed, version: 'test-2' } });
      },
    });
    assert.equal(later.entry.trustRule, null);
    assert.equal(later.dims.basis, 'artifact-with-claim');
  });

  test("a trust rule withdrawn later doesn't downgrade evidence recorded under it", () => {
    const withdrawn = graded(trustedRun(), {
      change: (i) => {
        i.steps.splice(2, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:35:00Z', governed: { ...structuredClone(i.tenant.governed), version: 'test-2', trustRules: [] } });
      },
    });
    assert.deepEqual(withdrawn.entry.trustRule, RULE);
    assert.equal(withdrawn.dims.basis, 'approved-trusted-check-result');
  });

  test('the rule recorded is the first in force that the evidence meets, in governed order', () => {
    const other: TrustRule = { ...RULE, id: 'tr-0', app: 'other-app' };
    const second: TrustRule = { ...RULE, id: 'tr-2' };
    const g = graded(trustedRun(), { change: (i) => { i.tenant.governed.trustRules = [other, RULE, second]; } });
    assert.deepEqual(g.entry.trustRule, RULE);
  });

  test('a trusted check needs the platform to identify its producer as the rule\'s app', () => {
    for (const identifiedBy of ['uploader', 'unknown'] as const) {
      const g = graded(trustedRun({ producer: { identifiedBy, name: 'qa-runner', runner: 'external' } }));
      assert.equal(g.entry.trustRule, null, identifiedBy);
      assert.equal(g.dims.basis, 'artifact-with-claim', identifiedBy);
    }
    const otherApp = graded(trustedRun({ producer: { identifiedBy: 'platform', name: 'other-app', runner: 'external' } }));
    assert.equal(otherApp.entry.trustRule, null);
    assert.equal(otherApp.dims.basis, 'artifact-with-claim');
  });

  test("a trusted check needs to be a check run with the rule's check name", () => {
    const renamed = graded(trustedRun({ name: 'checkout-e2e-lite' }));
    assert.equal(renamed.entry.trustRule, null);
    assert.equal(renamed.dims.basis, 'artifact-with-claim');
    const artifact = graded(trustedRun({ kind: 'artifact' }));
    assert.equal(artifact.entry.trustRule, null);
    assert.equal(artifact.dims.basis, 'artifact-with-claim');
  });

  test('a repo workflow is never trusted, whatever a rule says', () => {
    const repo = graded(trustedRun({ producer: { identifiedBy: 'platform', name: 'qa-runner', runner: 'repo-workflow' } }));
    assert.equal(repo.entry.trustRule, null);
    assert.equal(repo.dims.basis, 'artifact-with-claim');
    // A GitHub Actions run is a repo workflow, so a rule naming Actions doesn't make it trusted.
    const actions = graded(
      { ...evidence('ev-1', A, gh('10:10:00')), name: 'checkout-e2e', producer: { identifiedBy: 'platform' as const, name: 'github-actions', runner: 'repo-workflow' as const } },
      { change: (i) => { i.tenant.governed.trustRules = [{ ...RULE, app: 'github-actions' }]; } },
    );
    assert.equal(actions.entry.trustRule, null);
    assert.equal(actions.dims.basis, 'artifact-with-claim');
  });

  test("an unknown runner meets the runner condition: the rule's statement covers it, and the report says it is the tenant's", () => {
    const g = graded(trustedRun({ producer: { identifiedBy: 'platform', name: 'qa-runner', runner: 'unknown' } }));
    assert.deepEqual(g.entry.trustRule, RULE);
    assert.equal(g.dims.basis, 'approved-trusted-check-result');
  });
});

describe('what a trusted check result does and doesn\'t establish (ADR 0007)', () => {
  test('observed needs a trusted check, of established origin, at the matching commit, confirmed sufficient by a human', () => {
    const confirmed = graded(trustedRun(), { judge: ['ev-1'] });
    assert.equal(confirmed.dims.sufficiency, 'human-confirmed-in-scope');
    assert.equal(confirmed.label, 'observed');
    assert.deepEqual(supportProblems(confirmed.assessment.dimensions, A, confirmed.ledger.entries), []);
  });

  test("a trust rule doesn't make a check adequate: without a confirmation it is inferred", () => {
    const g = graded();
    assert.equal(g.dims.sufficiency, 'unknown');
    assert.equal(g.label, 'inferred');
  });

  test('a confirmation that also names an untrusted item gets the least confident basis', () => {
    const g = graded(trustedRun(), { judge: ['ev-1', 'ev-2'] });
    assert.equal(g.dims.sufficiency, 'human-confirmed-in-scope');
    assert.equal(g.dims.basis, 'artifact-with-claim');
    assert.equal(g.label, 'inferred');
  });
});

describe("why an item isn't trusted, in question 3 (ADR 0007)", () => {
  /** ev-1 as question 3 lists it under ob-1 in the approval's latest snapshot. */
  const offered = (g: { report: ReturnType<typeof auditorReport> }) => {
    const a = g.report.answers.evidenceAtApproval;
    assert.equal(a.status, 'stated');
    const approval = a.facts.approvals[0]!;
    const s = approval.revisions.at(-1) ?? approval.snapshot;
    const e = s.obligations.find((o) => o.obligation === 'ob-1')?.evidence.find((x) => x.id === 'ev-1');
    assert.ok(e, 'ev-1 is offered for ob-1');
    return e;
  };
  /** As `graded`, with the approval moved after ev-1 so question 3's snapshot holds it. */
  const q3 = (run: EvidenceItem = trustedRun(), change: (input: any) => void = () => {}) =>
    graded(run, {
      change: (i) => {
        i.steps[0].found.find((f: { type: string }) => f.type === 'review').at = gh('10:30:00');
        change(i);
      },
    });
  const unmet = (g: { report: ReturnType<typeof auditorReport> }) => offered(g).notTrusted?.unmet ?? null;

  test('a trusted item gives no reason, and an item that is not trusted always gives one', () => {
    assert.equal(offered(q3()).notTrusted, null);
    const n = offered(q3(trustedRun({ name: 'checkout-e2e-lite' }))).notTrusted;
    assert.ok(n);
    assert.ok(n.unmet.length > 0);
  });

  test('the platform not identifying the producer is listed exactly when it is so', () => {
    for (const identifiedBy of ['uploader', 'unknown'] as const) {
      assert.deepEqual(unmet(q3(trustedRun({ producer: { identifiedBy, name: 'qa-runner', runner: 'external' } }))), ['producer-not-platform'], identifiedBy);
    }
    assert.ok(!unmet(q3(trustedRun({ name: 'other' })))!.includes('producer-not-platform'));
  });

  test('not being a check run is listed exactly when it is so', () => {
    assert.deepEqual(unmet(q3(trustedRun({ kind: 'artifact' }))), ['not-check-run']);
    assert.ok(!unmet(q3(trustedRun({ name: 'other' })))!.includes('not-check-run'));
  });

  test('a repo workflow is listed exactly when it is so, whatever a rule says', () => {
    const repo = q3(trustedRun({ producer: { identifiedBy: 'platform', name: 'qa-runner', runner: 'repo-workflow' } }));
    assert.deepEqual(unmet(repo), ['repo-workflow']);
    assert.match(offered(repo).notTrusted!.why, /repo workflow/);
    assert.ok(!unmet(q3(trustedRun({ name: 'other' })))!.includes('repo-workflow'));
    assert.equal(unmet(q3(trustedRun({ producer: { identifiedBy: 'platform', name: 'qa-runner', runner: 'unknown' } }))), null);
  });

  test('every condition its entry misses is listed', () => {
    const all = q3(trustedRun({ kind: 'artifact', producer: { identifiedBy: 'uploader', name: 'qa-runner', runner: 'repo-workflow' } }));
    assert.deepEqual(unmet(all), ['producer-not-platform', 'not-check-run', 'repo-workflow']);
  });

  test('no rule matching is the reason exactly when its entry misses no condition by itself', () => {
    for (const g of [q3(trustedRun({ name: 'checkout-e2e-lite' })), q3(trustedRun({ producer: { identifiedBy: 'platform', name: 'other-app', runner: 'external' } }))]) {
      assert.deepEqual(unmet(g), ['no-rule']);
      assert.match(offered(g).notTrusted!.why, /no trust rule in force when it was recorded/);
    }
    // A rule added later: the ledger pins only hashes of governed inputs, so the reason can't say the rule came later.
    const late = q3(trustedRun(), (i) => {
        const governed = structuredClone(i.tenant.governed);
        i.tenant.governed.trustRules = [];
        i.steps.splice(2, 0, { kind: 'governance', id: 'gov-2', at: '2026-10-12T10:35:00Z', governed: { ...governed, version: 'test-2' } });
    });
    assert.deepEqual(unmet(late), ['no-rule']);
    assert.deepEqual(unmet(q3(trustedRun({ kind: 'artifact' }))), ['not-check-run']);
  });

  test("a recorded rule the entry doesn't meet is named, with what its fields miss", () => {
    const g = q3();
    const entries = g.ledger.entries.map((e) => ((e as unknown as TypedEntry).seq === g.entry.seq ? ({ ...g.entry, trustRule: { ...RULE, app: 'other-app', check: 'other-check' } } as unknown as typeof e) : e));
    const n = offered({ report: auditorReport({ ...g.ledger, entries }) }).notTrusted!;
    assert.deepEqual(n.unmet, ['other-app', 'other-check']);
    assert.match(n.why, /records trust rule tr-1/);
  });

  test('the reason is rendered next to the item', () => {
    const g = q3(trustedRun({ name: 'checkout-e2e-lite' }));
    assert.ok(renderAuditorReport(g.report).includes(offered(g).notTrusted!.why));
  });
});

describe('support for a trusted check result (ADR 0007, Ledger format)', () => {
  test('approved-trusted-check-result needs the evidence entry with its trust rule and the governance entry', () => {
    const g = graded();
    const d = g.assessment.dimensions;
    assert.deepEqual(supportProblems(d, A, g.ledger.entries), []);
    const withoutGovernance: SupportedDimensions = { ...d, basis: { ...d.basis, support: d.basis.support.filter((r) => g.ledger.entries[r.seq]!.kind !== 'governance') } };
    assert.match(supportProblems(withoutGovernance, A, g.ledger.entries).join('\n'), /basis: approved-trusted-check-result needs/);
  });

  test("a basis of approved-trusted-check-result on evidence with no trust rule is missing support", () => {
    const g = graded(trustedRun(), { change: (i) => { i.tenant.governed.trustRules = []; } });
    const d = g.assessment.dimensions;
    const overstated: SupportedDimensions = { ...d, basis: { ...d.basis, value: 'approved-trusted-check-result' } };
    assert.match(supportProblems(overstated, A, g.ledger.entries).join('\n'), /basis: approved-trusted-check-result needs/);
  });

  test("a recorded trust rule the evidence doesn't meet gives no trusted basis", () => {
    const g = graded();
    const tampered = { ...g.entry, trustRule: { ...RULE, check: 'other-check' } };
    const entries = g.ledger.entries.map((e) => ((e as unknown as TypedEntry).seq === g.entry.seq ? (tampered as unknown as typeof e) : e));
    assert.match(supportProblems(g.assessment.dimensions, A, entries).join('\n'), /basis: approved-trusted-check-result needs/);
  });
});

describe('the trust rule notice (ADR 0007)', () => {
  const notice = (g: ReturnType<typeof graded>) => g.report.notices.find((n) => n.id === 'trust-rules-tenant-statement');

  test("a report that shows a trusted check result quotes the rule's statement as the tenant's", () => {
    const g = graded();
    const n = notice(g);
    assert.ok(n);
    assert.match(n.why, /tr-1/);
    assert.ok(n.why.includes(RULE.statement));
    assert.match(n.why, /can't verify/);
    assert.deepEqual(n.support, [{ seq: g.entry.seq, hash: g.entry.hash }]);
    assert.match(renderAuditorReport(g.report), /qa-runner runs on hosts the acme\/pay repository has no access to\./);
  });

  test('no notice when no evidence is trusted', () => {
    assert.equal(notice(graded(trustedRun(), { change: (i) => { i.tenant.governed.trustRules = []; } })), undefined);
  });

  test('the governed-inputs notice names the trust rules', () => {
    const n = graded().report.notices.find((x) => x.id === 'governed-inputs-operator-supplied');
    assert.match(n!.why, /trust rules/);
  });
});

describe('trust rules in collected input', () => {
  const problems = (change: (input: any) => void) => {
    const input = mutable(workedInput());
    change(input);
    const r = validateCollectedInput(input);
    return r.ok ? [] : [...r.problems];
  };

  test('a trust rule names an ID, an app, a check, and a statement', () => {
    assert.deepEqual(problems((i) => { i.tenant.governed.trustRules = [RULE]; }), []);
    assert.match(problems((i) => { i.tenant.governed.trustRules = [{ ...RULE, statement: '' }]; }).join('\n'), /trustRules\[0\]\.statement/);
    assert.match(problems((i) => { i.tenant.governed.trustRules = [{ id: 'tr-1', app: 'qa-runner', check: 'checkout-e2e' }]; }).join('\n'), /trustRules\[0\]/);
    assert.match(problems((i) => { i.tenant.governed.trustRules = [RULE, RULE]; }).join('\n'), /duplicate rule tr-1/);
  });

  test("a GitHub Actions run's runner is a repo workflow", () => {
    assert.match(
      problems((i) => { i.steps[1].found[0].producer.runner = 'external'; }).join('\n'),
      /steps\[1\]\.found\[0\]\.producer\.runner/,
    );
    assert.match(problems((i) => { i.steps[1].found[0].producer.runner = 'unknown'; }).join('\n'), /producer\.runner/);
  });
});
