import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import { handoffReport, type Governance, type TypedEntry } from '@fieldstationsh/core';

import {
  acceptRisk,
  act,
  authorize,
  collect,
  compileConfigToGovernance,
  judge,
  ledgerPath,
  link,
  openTenant,
  parseFieldstationConfig,
  readLedgerFile,
  retract,
  split,
  tokenUser,
  type TenantDir,
} from '../src/index.ts';
import { AUTHOR, buildRecording, CHANGE, createDeps, createNetwork, REVIEWER, ROOT } from './fixtures.ts';

const base = mkdtempSync(join(tmpdir(), 'fieldstation-act-'));
after(() => rmSync(base, { recursive: true, force: true }));

let seq = 0;
const newTenant = (): TenantDir => openTenant(join(base, `t${++seq}`), 'acme');

const checkoutConfig = parseFieldstationConfig({
  version: 'cfg-1',
  policies: [
    {
      id: 'checkout-risk',
      risk: 'high',
      paths: ['src/checkout.ts'],
      text: 'Verify checkout total validation handles negative cents.',
    },
  ],
  sufficiencyRules: [{ id: 'independent-human', role: null }],
});

const governanceWithRoster: Governance = compileConfigToGovernance(checkoutConfig, [
  { actor: AUTHOR.login, human: 'yes', ai: 'no', roles: ['engineer'] },
  { actor: REVIEWER.login, human: 'yes', ai: 'no', roles: ['maintainer'] },
]);

function networkWithUser(user: typeof AUTHOR) {
  return createNetwork(buildRecording('open'), (req) => (req === tokenUser ? { status: 200, body: user } : undefined));
}

async function setupPrWithPolicyObligation() {
  const t = newTenant();
  const net = networkWithUser(REVIEWER);
  const res = await collect(CHANGE, t, governanceWithRoster, 'tok', createDeps(net.fetchFn, 0));
  assert.deepEqual(res.problems, []);
  const ledger = readLedgerFile(ledgerPath(t, CHANGE));
  const typed = ledger.entries as unknown as readonly TypedEntry[];
  const obligation = typed.find((e): e is TypedEntry<'obligation'> => e.kind === 'obligation');
  assert.ok(obligation !== undefined, 'expected policy obligation from .fieldstation.json');
  return { tenant: t, obligationId: obligation.id };
}

describe('operator commands: link, judge, accept-risk, retract, split', () => {
  test('policy from .fieldstation.json creates obligation; link + independent human judge grants human-confirmed-in-scope', async () => {
    const { tenant, obligationId } = await setupPrWithPolicyObligation();

    // Link evidence cr-5001 to the policy obligation
    const linked = await act(
      link('cr-5001', obligationId),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 100),
    );
    assert.equal(linked.ledger.outcome, 'appended');
    assert.deepEqual(linked.problems, []);
    assert.deepEqual(linked.notes, []);

    // Independent human judgment counts and sets sufficiency = human-confirmed-in-scope
    const judged = await act(
      judge({
        obligation: obligationId,
        value: 'human-confirmed-in-scope',
        scope: 'Verified checkout negative-cents check on unit tests',
        reason: 'Unit tests cover negative input rejection cleanly',
        evidence: ['cr-5001'],
        coversWholeCriterion: true,
      }),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 200),
    );
    assert.equal(judged.ledger.outcome, 'appended');
    assert.deepEqual(judged.problems, []);
    assert.deepEqual(judged.notes, []);

    const report = handoffReport(readLedgerFile(ledgerPath(tenant, CHANGE)));
    assert.equal(report.answers.evidenceAtHead.status, 'stated');
    const ob = report.answers.evidenceAtHead.facts.obligations.find((o) => o.obligation === obligationId)!;
    assert.equal(ob.dimensions.sufficiency, 'human-confirmed-in-scope');
  });

  test('--run-by agent judge is recorded, emits visible rejection note, and never grants human-confirmed-in-scope', async () => {
    const { tenant, obligationId } = await setupPrWithPolicyObligation();

    await act(
      link('cr-5001', obligationId),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 100),
    );

    const agentJudge = await act(
      judge({
        obligation: obligationId,
        value: 'human-confirmed-in-scope',
        scope: 'Agent automated review',
        reason: 'CI passed',
        evidence: ['cr-5001'],
        coversWholeCriterion: true,
      }),
      'agent',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 200),
    );
    assert.equal(agentJudge.ledger.outcome, 'appended');
    assert.ok(agentJudge.notes.some((n) => /run by an agent.*does not count/i.test(n)));

    const report = handoffReport(readLedgerFile(ledgerPath(tenant, CHANGE)));
    assert.equal(report.answers.evidenceAtHead.status, 'stated');
    const ob = report.answers.evidenceAtHead.facts.obligations.find((o) => o.obligation === obligationId)!;
    assert.notEqual(ob.dimensions.sufficiency, 'human-confirmed-in-scope');
    assert.equal(ob.dimensions.sufficiency, 'unknown');
    assert.ok(ob.judgments[0]!.unmet.includes('run-by-not-person'));
  });

  test('PR-author self-judgment (--run-by person) never grants human-confirmed-in-scope', async () => {
    const { tenant, obligationId } = await setupPrWithPolicyObligation();

    await act(
      link('cr-5001', obligationId),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(AUTHOR).fetchFn, 100),
    );

    const selfJudge = await act(
      judge({
        obligation: obligationId,
        value: 'human-confirmed-in-scope',
        scope: 'Author checked own PR',
        reason: 'Looks good to me',
        evidence: ['cr-5001'],
        coversWholeCriterion: true,
      }),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(AUTHOR).fetchFn, 200),
    );
    assert.equal(selfJudge.ledger.outcome, 'appended');
    assert.ok(selfJudge.notes.some((n) => /PR author.*does not count/i.test(n)));

    const report = handoffReport(readLedgerFile(ledgerPath(tenant, CHANGE)));
    assert.equal(report.answers.evidenceAtHead.status, 'stated');
    const ob = report.answers.evidenceAtHead.facts.obligations.find((o) => o.obligation === obligationId)!;
    assert.equal(ob.dimensions.sufficiency, 'unknown');
    assert.ok(ob.judgments[0]!.unmet.includes('judge-not-independent'));
  });

  test('rejects @-mentions, emails, and secrets in operator free text before any network call', async () => {
    const { tenant, obligationId } = await setupPrWithPolicyObligation();

    for (const bad of [
      { scope: 'Reviewed with @alice-author', reason: 'ok' },
      { scope: 'ok', reason: 'Contact alice@example.com' },
      { scope: 'ok', reason: 'Used ghp_1234567890abcdefghij1234567890' },
      { scope: 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig', reason: 'ok' },
    ]) {
      const net = networkWithUser(REVIEWER);
      const res = await act(
        judge({
          obligation: obligationId,
          value: 'needs-review',
          scope: bad.scope,
          reason: bad.reason,
          evidence: [],
          coversWholeCriterion: false,
        }),
        'person',
        CHANGE,
        tenant,
        governanceWithRoster,
        'tok',
        createDeps(net.fetchFn, 300),
      );
      assert.equal(res.ledger.outcome, 'refused');
      assert.deepEqual(net.sent, [], 'must refuse before any network call');
    }
  });

  test('accept-risk and retract append cleanly, and split refuses --run-by agent', async () => {
    const { tenant, obligationId } = await setupPrWithPolicyObligation();

    const risk = await act(
      acceptRisk({ obligation: obligationId, scope: 'Checkout edge case', reason: 'Followed up in next sprint' }),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 100),
    );
    assert.equal(risk.ledger.outcome, 'appended');
    const riskId = risk.items.find((i) => i.startsWith('ra-'))!;

    const retracted = await act(
      retract(riskId, 'Fixed before merge instead'),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 200),
    );
    assert.equal(retracted.ledger.outcome, 'appended');
    assert.ok(retracted.items.some((i) => i.startsWith('co-')));

    const agentSplit = await act(
      split(obligationId, ['Part one', 'Part two']),
      'agent',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 300),
    );
    assert.equal(agentSplit.ledger.outcome, 'refused');
    assert.match(agentSplit.ledger.reason!, /only a person splits/);

    // Person split succeeds and produces pt-* split part IDs
    const personSplit = await act(
      split(obligationId, ['Part one', 'Part two']),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 400),
    );
    assert.equal(personSplit.ledger.outcome, 'appended');
    const splitParts = personSplit.items.filter((i) => i.startsWith('pt-'));
    assert.equal(splitParts.length, 2);

    // Authorize under agent emits note; under person counts cleanly
    const agentAuth = await act(
      authorize(splitParts[0]!),
      'agent',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 500),
    );
    assert.equal(agentAuth.ledger.outcome, 'appended');
    assert.ok(agentAuth.notes.some((n) => /authorization counts only when --run-by person/i.test(n)));
  });

  test('does not leak untrusted secret/PII unknown IDs into collection-log.jsonl and enforces head/governance/token/coverage checks', async () => {
    const { tenant, obligationId } = await setupPrWithPolicyObligation();

    // Unknown target containing a secret & @-mention must NOT land in collection-log.jsonl
    const secretId = 'ghp_1234567890abcdefghij1234567890-@alice';
    const badRetract = await act(
      retract(secretId, 'Removing stale entry'),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 100),
    );
    assert.equal(badRetract.ledger.outcome, 'refused');
    const rawLog = readFileSync(tenant.collectionLog, 'utf8');
    assert.equal(rawLog.includes('ghp_1234567890'), false);
    assert.equal(rawLog.includes('@alice'), false);

    // Stale live head refusal
    const stalePr = createNetwork(buildRecording('open'), (req) => {
      if (req === tokenUser) return { status: 200, body: REVIEWER };
      if (req === `${ROOT}/pulls/${CHANGE.number}`) {
        const basePr = buildRecording('open').get(req)!.body as Record<string, unknown>;
        return { status: 200, body: { ...basePr, head: { sha: 'f'.repeat(40) } } };
      }
      return undefined;
    });
    const stale = await act(
      link('cr-5001', obligationId),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(stalePr.fetchFn, 200),
    );
    assert.equal(stale.ledger.outcome, 'refused');
    assert.match(stale.ledger.reason!, /PR's head is/);

    // Governance mismatch refusal
    const govMismatch = await act(
      link('cr-5001', obligationId),
      'person',
      CHANGE,
      tenant,
      { ...governanceWithRoster, version: 'other-gov' },
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 300),
    );
    assert.equal(govMismatch.ledger.outcome, 'refused');
    assert.match(govMismatch.ledger.reason!, /differ from the set in force/);

    // Installation token (GET /user returns 403) refused
    const noUser = createNetwork(buildRecording('open'), (req) => (req === tokenUser ? { status: 403, body: { message: 'Forbidden' } } : undefined));
    const appTok = await act(
      link('cr-5001', obligationId),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(noUser.fetchFn, 400),
    );
    assert.equal(appTok.ledger.outcome, 'refused');
    assert.match(appTok.ledger.reason!, /GET \/user/);

    // coversWholeCriterion: false produces visible note and does not grant human-confirmed-in-scope
    const partial = await act(
      judge({
        obligation: obligationId,
        value: 'human-confirmed-in-scope',
        scope: 'Checked happy path only',
        reason: 'Partial verification',
        evidence: [],
        coversWholeCriterion: false,
      }),
      'person',
      CHANGE,
      tenant,
      governanceWithRoster,
      'tok',
      createDeps(networkWithUser(REVIEWER).fetchFn, 500),
    );
    assert.equal(partial.ledger.outcome, 'appended');
    assert.ok(partial.notes.some((n) => /--covers-whole-criterion/i.test(n)));
  });
});
