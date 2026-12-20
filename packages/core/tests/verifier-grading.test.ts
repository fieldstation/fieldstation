import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import {
  CHANGE_UNVERIFIED,
  EVIDENCE_BUNDLE_SCHEMA,
  buildLedger,
  changeVerified,
  checkReached,
  checksReached,
  computeGuarantees,
  depthRunOverrides,
  evaluateRetestOutcome,
  evidenceBundleToCollectedItem,
  gradeEvidenceBundle,
  guaranteesLine,
  handoffBrief,
  handoffReport,
  matchesRiskPath,
  retestWords,
  retestsLine,
  resolveReviewDepth,
  riskGuidancePrompt,
  riskPolicyWords,
  sealEvidenceBundle,
  unverifiedOf,
  unverifiedWords,
  validateCollectedInput,
  validateEvidenceBundle,
  type CollectedInput,
  type RiskPolicy,
  type VerificationEvidenceBundleBody,
} from '../src/index.ts';

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

const C1 = 'a'.repeat(40);
const C2 = 'b'.repeat(40);
const TREE = 'c'.repeat(40);
const BASE = 'd'.repeat(40);

function sampleBody(
  overrides: Partial<VerificationEvidenceBundleBody> = {},
): VerificationEvidenceBundleBody {
  return {
    schema: EVIDENCE_BUNDLE_SCHEMA,
    exported_at: '2026-12-18T10:00:00Z',
    change: {
      host: 'github.com',
      repo: 'acme/shop',
      pr: 42,
      head_sha: C1,
      checked_sha: C1,
      build_state: 'known',
      pr_head_served: true,
    },
    run: {
      id: 'run-001',
      kind: 'review',
      follows: null,
      started_at: '2026-12-18T09:55:00Z',
      ended_at: '2026-12-18T09:59:00Z',
      end: 'completed',
      change_verified: true,
    },
    execution: {
      executor_kind: 'claude-code',
      model: 'claude-sonnet-4-6',
      confinement: 'agent-settings',
      guarantees: {
        confined: false,
        fenced: true,
        captures_by_fieldstation: 1,
        passwords_hidden_count: 1,
        own_agent: false,
      },
      initiated_by: {
        actor_id: 'act-123456789abc',
        github_login_hash: sha256('alice'),
        is_pr_author: false,
      },
    },
    risk_and_scope: {
      depth: 'deep',
      tier: 'high',
      matched_areas: [{ name: 'checkout', risk: 'high' }],
      skipped_reason: null,
    },
    checks: [
      {
        id: 'chk-1',
        text_hash: sha256('Discount clamps at zero'),
        source: 'ticket',
        outcome: 'passed',
        basis: 'seen',
        evidence_hashes: [sha256('png-bytes')],
      },
    ],
    limits: [],
    findings: [],
    human_post: null,
    ...overrides,
  };
}

describe('changeVerified and check reachability (verdict.ts)', () => {
  test('only seen passed or failed checks count as reached', () => {
    assert.equal(checkReached({ outcome: 'passed', basis: 'seen' }), true);
    assert.equal(checkReached({ outcome: 'failed', basis: 'seen' }), true);
    assert.equal(checkReached({ outcome: 'passed', basis: 'inferred' }), false);
    assert.equal(checkReached({ outcome: 'passed', basis: 'own-tools' }), false);
    assert.equal(checkReached({ outcome: 'blocked', basis: 'seen' }), false);
    assert.equal(checkReached({ outcome: 'unknown', basis: 'seen' }), false);
    assert.equal(checkReached({ outcome: null, basis: 'seen' }), false);
    assert.equal(checkReached({ outcome: 'passed', inferred: true }), false);
    assert.equal(checkReached({ outcome: 'passed', own_tools: true }), false);
  });

  test('changeVerified requires a completed planned run with >= 1 check and all reached', () => {
    assert.equal(changeVerified(false, 'completed', [{ outcome: 'passed', basis: 'seen' }]), null);
    assert.equal(changeVerified(true, 'timed_out', [{ outcome: 'passed', basis: 'seen' }]), null);
    assert.equal(changeVerified(true, 'completed', []), false);
    assert.equal(
      changeVerified(true, 'completed', [
        { outcome: 'passed', basis: 'seen' },
        { outcome: 'passed', basis: 'inferred' },
      ]),
      false,
    );
    assert.equal(
      changeVerified(true, 'completed', [
        { outcome: 'passed', basis: 'seen' },
        { outcome: 'failed', basis: 'seen' },
      ]),
      true,
    );
  });

  test('unverifiedWords and unverifiedOf produce honest copy', () => {
    assert.equal(unverifiedWords({ reached: 0, of: 3 }), CHANGE_UNVERIFIED);
    assert.equal(unverifiedWords({ reached: 1, of: 15 }), 'Partly verified: 1 of 15 checks reached');
    assert.equal(
      unverifiedOf({
        change_verified: false,
        checks: [
          { outcome: 'passed', basis: 'seen' },
          { outcome: 'blocked', basis: 'seen' },
        ],
      }),
      'Partly verified: 1 of 2 checks reached',
    );
    assert.equal(
      unverifiedOf({ change_verified: true, checks: [{ outcome: 'passed', basis: 'seen' }] }),
      null,
    );
    assert.deepEqual(
      checksReached([
        { outcome: 'passed', basis: 'seen' },
        { outcome: 'passed', basis: 'own-tools' },
      ]),
      { reached: 1, of: 2 },
    );
  });
});

describe('execution guarantees (guarantees.ts)', () => {
  test('unconfined and own-agent runs never claim hidden passwords', () => {
    const unconfined = computeGuarantees({
      confinement: 'none',
      ownAgent: false,
      harnessCaptures: 2,
      hiddenCredentialCount: 3,
    });
    assert.equal(unconfined.confined, false);
    assert.equal(unconfined.fenced, false);
    assert.equal(unconfined.passwords_hidden_count, 0);
    assert.equal(unconfined.captures_by_fieldstation, 2);
    assert.equal(guaranteesLine(unconfined), 'Unconfined · captures by Fieldstation');

    const ownAgent = computeGuarantees({
      confinement: 'agent-settings',
      ownAgent: true,
      harnessCaptures: 1,
      hiddenCredentialCount: 2,
    });
    assert.equal(ownAgent.fenced, false);
    assert.equal(ownAgent.passwords_hidden_count, 0);
    assert.equal(guaranteesLine(ownAgent), 'Your agent, unconfined · captures by Fieldstation');
  });

  test('fenced and container runs report hidden passwords honestly and zero mixed captures', () => {
    const fenced = computeGuarantees({
      confinement: 'agent-settings',
      ownAgent: false,
      harnessCaptures: 3,
      hiddenCredentialCount: 2,
    });
    assert.equal(fenced.fenced, true);
    assert.equal(fenced.passwords_hidden_count, 2);
    assert.equal(
      guaranteesLine(fenced),
      "Limited by the agent's own settings · captures by Fieldstation · 2 passwords hidden from agent",
    );

    const mixed = computeGuarantees({
      confinement: 'container',
      ownAgent: false,
      harnessCaptures: 2,
      nonHarnessCaptures: 1,
      hiddenCredentialCount: 1,
    });
    assert.equal(mixed.confined, true);
    assert.equal(mixed.captures_by_fieldstation, 0);
    assert.equal(guaranteesLine(mixed), 'Confined · 1 password hidden from agent');
  });
});

describe('risk & depth classifier (risk.ts)', () => {
  const policy: RiskPolicy = {
    default_depth: 'standard',
    areas: [
      {
        name: 'Checkout',
        risk: 'high',
        description: 'Payment totals, discounts, and order submission',
        paths: ['src/checkout/**'],
        guidance: 'Verify totals cannot go negative.',
      },
      {
        name: 'Marketing copy',
        risk: 'low',
        description: 'Static landing page text and footer links',
        paths: ['docs/**', 'src/marketing/**'],
      },
    ],
  };

  test('matchesRiskPath supports *, **, and ? without regex backtracking', () => {
    assert.equal(matchesRiskPath('src/checkout/tax.ts', 'src/checkout/**'), true);
    assert.equal(matchesRiskPath('src/checkout/a/b/c.ts', 'src/checkout/**'), true);
    assert.equal(matchesRiskPath('src/other/tax.ts', 'src/checkout/**'), false);
    assert.equal(matchesRiskPath('docs/v1/faq.md', 'docs/v?/faq.md'), true);
  });

  test('high risk wins over low risk and explicit depth overrides', () => {
    const plan = resolveReviewDepth(policy, {
      files: ['docs/readme.md', 'src/checkout/discount.ts'],
    });
    assert.equal(plan.tier, 'high');
    assert.equal(plan.depth, 'deep');
    assert.equal(plan.overridden, false);
    assert.deepEqual(depthRunOverrides(plan.depth), { self_check: true, compare: true, reproduce: true });
    assert.match(riskGuidancePrompt(plan) ?? '', /Checkout \[high risk\]/);

    const override = resolveReviewDepth(policy, {
      files: ['src/checkout/discount.ts'],
      requested: 'break-glass',
    });
    assert.equal(override.depth, 'break-glass');
    assert.equal(override.tier, 'high');
    assert.equal(override.overridden, true);
    assert.equal(depthRunOverrides('break-glass').minutes, 8);
    assert.equal(riskPolicyWords(policy), '2 areas (1 high, 1 low) · default standard');

    // Prose / title matching when no file paths are provided
    const prosePlan = resolveReviewDepth(policy, {
      title: 'Fix payment cart rounding in checkout',
    });
    assert.equal(prosePlan.tier, 'high');
    assert.equal(prosePlan.depth, 'deep');
    assert.equal(prosePlan.matched[0]?.name, 'Checkout');
  });
});

describe('fieldstation-evidence/1 validation, 6-dimension grading, and ledger ingestion', () => {
  test('accepts agent-agnostic executor slugs and rejects dishonest guarantees', () => {
    const codexBundle = sealEvidenceBundle(
      sampleBody({
        execution: {
          ...sampleBody().execution,
          executor_kind: 'codex',
        },
      }),
      sha256,
      true,
    );
    assert.deepEqual(validateEvidenceBundle(codexBundle, sha256), []);

    const dishonest = sealEvidenceBundle(
      sampleBody({
        execution: {
          ...sampleBody().execution,
          confinement: 'none',
          guarantees: {
            confined: false,
            fenced: false,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 1,
            own_agent: false,
          },
        },
      }),
      sha256,
      true,
    );
    const errors = validateEvidenceBundle(dishonest, sha256);
    assert.ok(errors.some((e) => e.includes('passwords_hidden_count')));
  });

  test('grades Section 3 dimensions honestly: never self-authorizes, never auto-confirms, flags stale/blocked', () => {
    const passing = sealEvidenceBundle(sampleBody(), sha256, true);
    const grade = gradeEvidenceBundle(passing, C1);
    assert.equal(grade.claim, 'reported-pass');
    assert.equal(grade.basis, 'artifact-with-claim');
    assert.equal(grade.provenance, 'claimed');
    assert.equal(grade.revision, 'unknown');
    assert.equal(grade.sufficiency, 'unknown');

    // Pushing C2 marks C1 bundle mismatch-established (stale)
    const staleGrade = gradeEvidenceBundle(passing, C2);
    assert.equal(staleGrade.revision, 'mismatch-established');

    // Mid-run deploy change marks mismatch-established and blocked-or-not-assessed
    const changed = sealEvidenceBundle(
      sampleBody({
        change: { ...sampleBody().change, build_state: 'changed' },
      }),
      sha256,
      true,
    );
    const changedGrade = gradeEvidenceBundle(changed, C1);
    assert.equal(changedGrade.claim, 'blocked-or-not-assessed');
    assert.equal(changedGrade.revision, 'mismatch-established');

    // Unresolved limits block passing
    const withLimit = sealEvidenceBundle(
      sampleBody({
        limits: [{ id: 'lim-1', summary_hash: sha256('MFA prompt blocked admin flow') }],
      }),
      sha256,
      true,
    );
    assert.equal(gradeEvidenceBundle(withLimit, C1).claim, 'blocked-or-not-assessed');

    // Confirmed fix finding produces reported-failure
    const withFailure = sealEvidenceBundle(
      sampleBody({
        findings: [
          {
            id: 'fnd-1',
            title_hash: sha256('Negative discount allowed'),
            check_id: 'chk-1',
            basis: 'seen',
            withdrawn_by_agent: false,
            evidence_hashes: [sha256('png-bytes')],
            retests: [],
            human_decision: {
              validity: 'confirmed',
              dismissal_reason: null,
              severity: 'high',
              plan: 'fix',
              decided_by_actor: 'act-reviewer',
              decided_at: '2026-12-18T10:05:00Z',
            },
          },
        ],
      }),
      sha256,
      true,
    );
    assert.equal(gradeEvidenceBundle(withFailure, C1).claim, 'reported-failure');
  });

  test('ingests bundle into core ledger, keeps provenance claimed, and marks stale on C2', () => {
    const bundle = sealEvidenceBundle(sampleBody(), sha256, true);
    const evidenceItem = evidenceBundleToCollectedItem(bundle);

    const input: CollectedInput = {
      change: { host: 'github.com', owner: 'acme', repo: 'shop', number: 42 },
      tenant: {
        id: 'acme',
        governed: {
          version: 'v1',
          approval: 'operator-supplied',
          roster: [],
          aiApps: [],
          automationApps: [],
          prompterSources: [],
          authorizationRules: [],
          sufficiencyRules: [],
          policies: [
            {
              id: 'checkout-policy',
              version: '1',
              selector: { paths: ['src/checkout/**'] },
              text: 'Checkout changes require behavioral verification.',
            },
          ],
          trustRules: [],
          ciConfig: [],
        },
      },
      steps: [
        {
          kind: 'collection',
          id: 'run-collect-1',
          start: '2026-12-18T10:01:00Z',
          end: '2026-12-18T10:02:00Z',
          head: C1,
          found: [
            { type: 'actor', id: 'act-author', account: 'user', app: null },
            {
              type: 'participant',
              id: 'part-1',
              role: 'author',
              actor: 'act-author',
              source: 'platform',
              detail: 'PR author',
              at: { basis: 'platform-recorded', clock: 'github', time: '2026-12-18T09:00:00Z' },
            },
            {
              type: 'commit',
              sha: C1,
              tree: TREE,
              parents: [BASE],
              at: { basis: 'producer-reported', time: '2026-12-18T09:00:00Z' },
            },
            {
              type: 'changed-paths',
              id: 'cp-1',
              revision: C1,
              mergeBase: BASE,
              source: 'platform-api',
              complete: true,
              paths: [{ path: 'src/checkout/discount.ts', previous: null }],
              at: { basis: 'platform-recorded', clock: 'github', time: '2026-12-18T09:05:00Z' },
            },
            evidenceItem,
            {
              type: 'link',
              id: 'lnk-1',
              subject: {
                kind: 'evidence',
                evidence: evidenceItem.id,
                obligation: 'policy:checkout-policy',
              },
              via: 'producer',
              actor: null,
              at: { basis: 'producer-reported', time: '2026-12-18T10:00:00Z' },
            },
          ],
          unreached: [],
        },
      ],
    };

    const ledger1 = buildLedger(input, { sha256Hex: sha256, recordedBy: 'test' });
    const report1 = handoffReport(ledger1);
    assert.equal(report1.answers.unresolved.status, 'stated');
    const ob1 = report1.answers.unresolved.facts.obligations[0]!;
    assert.equal(ob1.dimensions.claim, 'reported-pass');
    assert.equal(ob1.dimensions.basis, 'artifact-with-claim');
    assert.equal(ob1.dimensions.provenance, 'claimed');
    assert.equal(ob1.dimensions.revision, 'unknown');
    assert.equal(ob1.dimensions.sufficiency, 'unknown');

    // Push C2 -> bundle becomes mismatch-established (stale)
    const ledger2 = buildLedger(
      {
        ...input,
        steps: [
          ...input.steps,
          {
            kind: 'collection',
            id: 'run-collect-2',
            start: '2026-12-18T10:10:00Z',
            end: '2026-12-18T10:11:00Z',
            head: C2,
            found: [
              {
                type: 'commit',
                sha: C2,
                tree: TREE,
                parents: [C1],
                at: { basis: 'producer-reported', time: '2026-12-18T10:09:00Z' },
              },
            ],
            unreached: [],
          },
        ],
      },
      { sha256Hex: sha256, recordedBy: 'test' },
    );
    const report2 = handoffReport(ledger2);
    const brief2 = handoffBrief(report2);
    assert.equal(brief2.head, C2);
    assert.equal(report2.answers.unresolved.status, 'stated');
    assert.equal(report2.answers.unresolved.facts.obligations[0]!.dimensions.revision, 'mismatch-established');
  });

  test('enforces strict bundle validation invariants and human-confirmed fix precedence', () => {
    // 1. redaction_enforced: false is rejected
    const unredacted = sealEvidenceBundle(sampleBody(), sha256, false);
    assert.ok(validateEvidenceBundle(unredacted, sha256).some((e) => e.includes('redaction_enforced')));

    // 2. pr_head_served=true requires build_state='known' and checked_sha === head_sha
    const badServed = sealEvidenceBundle(
      sampleBody({
        change: { ...sampleBody().change, build_state: 'unverified', pr_head_served: true },
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(badServed, sha256).some((e) => e.includes('pr_head_served')));

    // 3. change_verified=true requires build_state='known' and pr_head_served=true
    const unservedVerified = sealEvidenceBundle(
      sampleBody({
        change: { ...sampleBody().change, build_state: 'unverified', pr_head_served: false },
        run: { ...sampleBody().run, change_verified: true },
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(unservedVerified, sha256).some((e) => e.includes('change_verified')));

    // 4. own-agent executor requires guarantees.own_agent === true; container cannot also be fenced
    const dishonestOwn = sealEvidenceBundle(
      sampleBody({
        execution: {
          ...sampleBody().execution,
          executor_kind: 'own-agent',
          confinement: 'none',
          guarantees: {
            confined: false,
            fenced: false,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 0,
            own_agent: false,
          },
        },
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(dishonestOwn, sha256).some((e) => e.includes('own_agent')));

    const dishonestContainer = sealEvidenceBundle(
      sampleBody({
        execution: {
          ...sampleBody().execution,
          confinement: 'container',
          guarantees: {
            confined: true,
            fenced: true,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 1,
            own_agent: false,
          },
        },
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(dishonestContainer, sha256).some((e) => e.includes('fenced')));

    // 5. @-mentions in check IDs and malformed github_login_hash are rejected
    const mentionId = sealEvidenceBundle(
      sampleBody({
        checks: [{ ...sampleBody().checks[0]!, id: 'chk-@alice' }],
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(mentionId, sha256).some((e) => e.includes('@-mentions')));

    const badLoginHash = sealEvidenceBundle(
      sampleBody({
        execution: {
          ...sampleBody().execution,
          initiated_by: { actor_id: 'act-1', github_login_hash: 'not-a-64-hex', is_pr_author: false },
        },
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(badLoginHash, sha256).some((e) => e.includes('github_login_hash')));

    // 6. Human-confirmed fix overrides withdrawn_by_agent=true in gradeEvidenceBundle
    const withdrawnButConfirmed = sealEvidenceBundle(
      sampleBody({
        findings: [
          {
            id: 'fnd-confirmed',
            title_hash: sha256('Bug persists'),
            check_id: 'chk-1',
            basis: 'seen',
            withdrawn_by_agent: true,
            evidence_hashes: [sha256('png-bytes')],
            retests: [],
            human_decision: {
              validity: 'confirmed',
              dismissal_reason: null,
              severity: 'high',
              plan: 'fix',
              decided_by_actor: 'act-reviewer',
              decided_at: '2026-12-18T10:05:00Z',
            },
          },
        ],
      }),
      sha256,
      true,
    );
    assert.equal(gradeEvidenceBundle(withdrawnButConfirmed, C1).claim, 'reported-failure');

    // 7. basis distinguishes assertion-only and none
    const assertionOnly = sealEvidenceBundle(
      sampleBody({
        checks: [{ ...sampleBody().checks[0]!, basis: 'inferred', evidence_hashes: [] }],
        run: { ...sampleBody().run, change_verified: false },
      }),
      sha256,
      true,
    );
    assert.equal(gradeEvidenceBundle(assertionOnly, C1).basis, 'assertion-only');

    const noChecks = sealEvidenceBundle(
      sampleBody({
        checks: [],
        run: { ...sampleBody().run, change_verified: false },
      }),
      sha256,
      true,
    );
    assert.equal(gradeEvidenceBundle(noChecks, C1).basis, 'none');

    // 8. build_state='changed' maps to mismatch-stated and validateCollectedInput refuses forged success
    const changedBundle = sealEvidenceBundle(
      sampleBody({
        change: { ...sampleBody().change, build_state: 'changed', pr_head_served: false },
        run: { ...sampleBody().run, change_verified: false },
      }),
      sha256,
      true,
    );
    const changedEv = evidenceBundleToCollectedItem(changedBundle);
    assert.equal(changedEv.outcome, 'other');
    assert.equal(changedEv.run.source, 'evidence-bundle');
    if (changedEv.run.source === 'evidence-bundle') {
      assert.equal(changedEv.run.buildState, 'changed');
    }

    const forgedInput: CollectedInput = {
      change: { host: 'github.com', owner: 'acme', repo: 'shop', number: 42 },
      tenant: {
        id: 'acme',
        governed: {
          version: 'v1',
          approval: 'operator-supplied',
          roster: [],
          aiApps: [],
          automationApps: [],
          prompterSources: [],
          authorizationRules: [],
          sufficiencyRules: [],
          policies: [],
          trustRules: [],
          ciConfig: [],
        },
      },
      steps: [
        {
          kind: 'collection',
          id: 'run-forged',
          start: '2026-12-18T10:00:00Z',
          end: '2026-12-18T10:01:00Z',
          head: C1,
          found: [
            {
              ...changedEv,
              outcome: 'success',
            },
          ],
          unreached: [],
        },
      ],
    };
    const res = validateCollectedInput(forgedInput);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.ok(res.problems.some((e) => e.includes('cannot report success')));
    }
  });

  test('pure retest demotion rules prevent claiming fixed on same build, unverified build, or incomplete run', () => {
    // 1. Completed run on new verified build counts as fixed
    const ok = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
    });
    assert.equal(ok.counted, 'fixed');
    assert.equal(ok.demotion, null);
    assert.equal(ok.result, 'passed');

    // 2. Same build demotes fixed -> inconclusive (same-build)
    const sameBuild = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C1,
      priorBuildSha: C1,
    });
    assert.equal(sameBuild.counted, 'inconclusive');
    assert.equal(sameBuild.demotion, 'same-build');
    assert.equal(sameBuild.result, 'unknown');
    assert.equal(retestWords(sameBuild.counted, sameBuild.demotion), 'Not reproduced on the same build');

    // 3. Unverified build or incomplete run demotes fixed -> inconclusive
    const unverified = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'unverified',
      checkedSha: null,
      priorBuildSha: C1,
    });
    assert.equal(unverified.counted, 'inconclusive');
    assert.equal(unverified.demotion, 'unverified-build');

    const incomplete = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'timed_out',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
    });
    assert.equal(incomplete.counted, 'inconclusive');
    assert.equal(incomplete.demotion, 'not-completed');

    // 4. Failures are never promoted
    const failed = evaluateRetestOutcome({
      reported: 'still-reproduces',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
    });
    assert.equal(failed.counted, 'still-reproduces');
    assert.equal(failed.result, 'failed');

    assert.equal(
      retestsLine(['still-reproduces', 'fixed', 'not-retested', 'fixed']),
      '2 fixed, 1 still reproduces, 1 not retested',
    );
    assert.equal(retestsLine([]), null);

    // 5. Unserved PR head and missing evidence demote fixed -> inconclusive
    const unserved = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
      prHeadServed: false,
      hasEvidence: true,
    });
    assert.equal(unserved.counted, 'inconclusive');
    assert.equal(unserved.demotion, 'unserved-head');

    const noEv = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
      prHeadServed: true,
      hasEvidence: false,
    });
    assert.equal(noEv.counted, 'inconclusive');
    assert.equal(noEv.demotion, 'no-evidence');

    const noAssertions = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
      prHeadServed: true,
      hasEvidence: true,
      hasAssertions: false,
    });
    assert.equal(noAssertions.counted, 'inconclusive');
    assert.equal(noAssertions.demotion, 'no-assertions');
    assert.equal(noAssertions.result, 'unknown');
    assert.match(retestWords(noAssertions.counted, noAssertions.demotion), /no automated assertions/i);

    // 6. Shell metacharacters in change.repo and @-mentions in dismissal_reason are rejected
    const badRepo = sealEvidenceBundle(
      sampleBody({
        change: { ...sampleBody().change, repo: 'acme/shop;rm -rf /' },
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(badRepo, sha256).some((e) => e.includes('change.repo')));

    const badDismissal = sealEvidenceBundle(
      sampleBody({
        findings: [
          {
            id: 'fnd-dismiss',
            title_hash: sha256('Minor'),
            check_id: 'chk-1',
            basis: 'seen',
            withdrawn_by_agent: false,
            evidence_hashes: [],
            retests: [],
            human_decision: {
              validity: 'dismissed',
              dismissal_reason: 'Dup of @alice report',
              severity: null,
              plan: null,
              decided_by_actor: 'act-reviewer',
              decided_at: '2026-12-18T10:05:00Z',
            },
          },
        ],
      }),
      sha256,
      true,
    );
    assert.ok(validateEvidenceBundle(badDismissal, sha256).some((e) => e.includes('dismissal_reason')));
  });
});
