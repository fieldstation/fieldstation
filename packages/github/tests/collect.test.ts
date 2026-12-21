import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import {
  handoffBrief,
  handoffReport,
  renderHandoffBrief,
  type Governance,
  type TypedEntry,
} from '@fieldstationsh/core';

import { collect } from '../src/collect.ts';
import { readCollectionLogFile, userLookup, type RunEntry } from '../src/collection-log.ts';
import { noGovernedInputs } from '../src/governed-file.ts';
import { readIdentityMap } from '../src/identity-map.ts';
import { readLedgerFile } from '../src/ledger-file.ts';
import { briefNames, logLine } from '../src/report.ts';
import { ledgerPath, openTenant, type TenantDir } from '../src/tenant.ts';
import {
  AUTHOR,
  buildRecording,
  CHANGE,
  createDeps,
  createNetwork,
  HEAD_SHA,
  LANDED_CHANGE,
  REVIEWER,
  ROOT,
  withRoster,
} from './fixtures.ts';

const base = mkdtempSync(join(tmpdir(), 'fieldstation-collect-'));
after(() => rmSync(base, { recursive: true, force: true }));

let seq = 0;
const newTenant = (): TenantDir => openTenant(join(base, `t${++seq}`), 'acme');
const writeGoverned = (g: Governance): string => {
  const p = join(base, `governed-${++seq}.json`);
  writeFileSync(p, JSON.stringify(g));
  return p;
};
const logOf = (t: TenantDir): readonly RunEntry[] => {
  const r = readCollectionLogFile(t.collectionLog);
  assert.deepEqual(r.errors, []);
  return r.entries.filter((e): e is RunEntry => e.kind === 'run');
};
const snapshotFiles = (t: TenantDir) => [ledgerPath(t, CHANGE), t.identityMap].map((p) => (existsSync(p) ? readFileSync(p, 'utf8') : null));

describe('end-to-end collection (open and squash-merged PRs)', () => {
  test('open PR: creates ledger, identity map, and log, renders handoff brief with logins, and second run is nothing-new', async () => {
    const t = newTenant();
    const responses = buildRecording('open');
    const { sent, fetchFn } = createNetwork(responses);
    const r = await collect(CHANGE, t, undefined, 'tok', createDeps(fetchFn));

    assert.deepEqual(r.problems, []);
    assert.equal(r.ledger.outcome, 'created');
    assert.equal(r.note, null);
    assert.deepEqual([...sent].sort(), [...responses.keys()].sort());

    const ledger = readLedgerFile(ledgerPath(t, CHANGE));
    assert.deepEqual(ledger.errors, []);
    assert.equal(r.ledger.entries, ledger.entries.length);
    assert.equal(r.markdown, renderHandoffBrief(handoffBrief(handoffReport(ledger)), briefNames(ledger, readIdentityMap(t.identityMap))));
    const [logged] = logOf(t);
    assert.equal(r.logLine, logLine(logged!));

    // Zero PII in ledger file
    const rawLedger = readFileSync(ledgerPath(t, CHANGE), 'utf8');
    assert.equal(rawLedger.includes(AUTHOR.login), false);
    assert.equal(rawLedger.includes('pair@example.com'), false);

    // Second identical run writes nothing new
    const before = snapshotFiles(t);
    const r2 = await collect(CHANGE, t, undefined, 'tok', createDeps(createNetwork(buildRecording('open')).fetchFn, 100));
    assert.deepEqual({ outcome: r2.ledger.outcome, entries: r2.ledger.entries, problems: r2.problems }, { outcome: 'nothing-new', entries: 0, problems: [] });
    assert.deepEqual(snapshotFiles(t), before);
    assert.equal(logOf(t).length, 2);
  });

  test('squash-merged PR: reconciles via patch-id as patch-equivalent-established and renders auditor report', async () => {
    const t = newTenant();
    const { fetchFn } = createNetwork(buildRecording('squash'));
    const r = await collect(CHANGE, t, undefined, 'tok', createDeps(fetchFn));

    assert.deepEqual(r.problems, []);
    assert.equal(r.ledger.outcome, 'created');
    assert.equal(r.logLine, null);
    assert.match(r.markdown!, /# Auditor report: github\.com\/acme\/shop#12/);

    const ledger = readLedgerFile(ledgerPath(t, CHANGE));
    const typed = ledger.entries as unknown as readonly TypedEntry[];
    const merge = typed.find((e): e is TypedEntry<'merge'> => e.kind === 'merge');
    assert.ok(merge !== undefined);
    assert.equal(merge.relation, 'patch-equivalent-established');
  });

  test('merge gap recovery: failed landed diff yields a note; subsequent run appends merge and renders auditor report', async () => {
    const t = newTenant();
    const responses = buildRecording('squash');
    responses.set(LANDED_CHANGE, { status: 500, body: null });
    const first = await collect(CHANGE, t, undefined, 'tok', createDeps(createNetwork(responses).fetchFn));
    assert.equal(first.ledger.outcome, 'created');
    assert.equal(first.markdown, null);
    assert.match(first.note!, /^No report\./);

    const second = await collect(CHANGE, t, undefined, 'tok', createDeps(createNetwork(buildRecording('squash')).fetchFn, 50));
    assert.equal(second.ledger.outcome, 'appended');
    assert.equal(second.note, null);
    assert.match(second.markdown!, /# Auditor report: github\.com\/acme\/shop#12/);
  });
});

describe('governed PR body claims (places)', () => {
  const checkbox = { id: 'staging-qa', text: 'Verified checkout flow on staging' };
  const governedWithClaims: Governance = {
    ...noGovernedInputs,
    version: 'claims-v1',
    claims: { places: ['pr-body'], checkboxes: [checkbox], grammar: 'claims-table-1' },
  };
  const bodyV1 = [
    '## Claims',
    '| Claim | Outcome | How shown | Revision |',
    '|---|---|---|---|',
    `| Checkout unit tests pass for Jane Doe | pass | [ci](https://github.com/acme/shop/actions/runs/8001/job/5001) | ${HEAD_SHA.slice(0, 7)} |`,
    '',
    `- [ ] ${checkbox.text}`,
  ].join('\n');
  const bodyV2 = bodyV1.replace('- [ ]', '- [x]');

  test('reads PR body places when governed claims are enabled, keeps raw text out of ledger, and tracks updates', async () => {
    const t = newTenant();
    const govPath = writeGoverned(governedWithClaims);

    const r1 = await collect(CHANGE, t, govPath, 'tok', createDeps(createNetwork(buildRecording('open', { body: bodyV1 })).fetchFn));
    assert.deepEqual(r1.problems, []);
    assert.equal(r1.ledger.outcome, 'created');

    const rawLedger = readFileSync(ledgerPath(t, CHANGE), 'utf8');
    // Zero raw PR body text / PII in ledger
    assert.equal(rawLedger.includes('Jane Doe'), false);
    assert.equal(rawLedger.includes('Verified checkout flow'), false);

    const entries1 = readLedgerFile(ledgerPath(t, CHANGE)).entries as unknown as readonly TypedEntry[];
    const claims1 = entries1.filter((e): e is TypedEntry<'claim'> => e.kind === 'claim');
    const reads1 = entries1.filter((e): e is TypedEntry<'claims-read'> => e.kind === 'claims-read');
    assert.equal(reads1.length, 1);
    assert.equal(claims1.length, 2);
    // Table row claim resolves both the evidence URL and the short revision SHA
    const rowClaim = claims1.find((c) => c.statement?.kind === 'table-row')!;
    assert.equal(rowClaim.value, 'reported-pass');
    assert.equal(rowClaim.pointers?.evidence.length, 1);
    assert.equal(rowClaim.revision !== null && typeof rowClaim.revision === 'object' ? rowClaim.revision.sha : null, HEAD_SHA);

    // Second run with updated checkbox retracts old checkbox claim and records new one
    const r2 = await collect(CHANGE, t, govPath, 'tok', createDeps(createNetwork(buildRecording('open', { body: bodyV2 })).fetchFn, 100));
    assert.equal(r2.ledger.outcome, 'appended');
    const entries2 = readLedgerFile(ledgerPath(t, CHANGE)).entries as unknown as readonly TypedEntry[];
    assert.equal(entries2.filter((e) => e.kind === 'claims-read').length, 2);
    assert.equal(entries2.filter((e) => e.kind === 'correction').length, 1);
  });

  test('adding or removing governed claims triggers a governance step cleanly', async () => {
    const t = newTenant();
    const govWithoutClaims = writeGoverned({ ...noGovernedInputs, version: 'base-v1' });
    const govWithClaims = writeGoverned({ ...governedWithClaims, version: 'base-v1' });

    await collect(CHANGE, t, govWithoutClaims, 'tok', createDeps(createNetwork(buildRecording('open', { body: bodyV1 })).fetchFn));
    // Adding claims section (even with same version string) must detect section hash change and record governance + claims
    const added = await collect(CHANGE, t, govWithClaims, 'tok', createDeps(createNetwork(buildRecording('open', { body: bodyV1 })).fetchFn, 50));
    assert.equal(added.ledger.outcome, 'appended');
    const afterAdd = readLedgerFile(ledgerPath(t, CHANGE)).entries as unknown as readonly TypedEntry[];
    assert.equal(afterAdd.filter((e) => e.kind === 'governance').length, 2);
    assert.equal(afterAdd.filter((e) => e.kind === 'claims-read').length, 1);

    // Removing claims section again must detect change cleanly without throwing
    const removed = await collect(CHANGE, t, govWithoutClaims, 'tok', createDeps(createNetwork(buildRecording('open', { body: bodyV1 })).fetchFn, 100));
    assert.equal(removed.ledger.outcome, 'appended');
    const afterRemove = readLedgerFile(ledgerPath(t, CHANGE)).entries as unknown as readonly TypedEntry[];
    assert.equal(afterRemove.filter((e) => e.kind === 'governance').length, 3);
  });
});

describe('governed roster, erasure, and refusals', () => {
  test('roster logins resolve cleanly, never appear in the log, and require --governed on subsequent runs', async () => {
    const t = newTenant();
    const g = writeGoverned(withRoster('g1', AUTHOR.login, REVIEWER.login));
    const { sent, fetchFn } = createNetwork(buildRecording('merge'));
    const r = await collect(CHANGE, t, g, 'tok', createDeps(fetchFn));

    assert.deepEqual(r.problems, []);
    assert.deepEqual(sent.slice(0, 2), [`GET /users/${AUTHOR.login}`, `GET /users/${REVIEWER.login}`]);
    const logText = readFileSync(t.collectionLog, 'utf8');
    assert.equal(logText.includes(AUTHOR.login), false);
    assert.equal(logText.includes(REVIEWER.login), false);
    assert.equal(logOf(t)[0]!.sources[0]!.request, userLookup);

    // Omitting --governed when governed inputs are in force refuses before sending any request
    const net2 = createNetwork(buildRecording('merge'));
    const refused = await collect(CHANGE, t, undefined, 'tok', createDeps(net2.fetchFn, 50));
    assert.equal(refused.ledger.outcome, 'refused');
    assert.match(refused.ledger.reason!, /pass --governed/);
    assert.deepEqual(net2.sent, []);
  });

  test('after identity map erasure, re-collecting logs actor-differs and adds no one back to map', async () => {
    const t = newTenant();
    await collect(CHANGE, t, undefined, 'tok', createDeps(createNetwork(buildRecording('merge')).fetchFn));
    const ledgerBefore = snapshotFiles(t)[0];
    rmSync(t.identityMap);

    const r = await collect(CHANGE, t, undefined, 'tok', createDeps(createNetwork(buildRecording('merge')).fetchFn, 100));
    assert.equal(r.ledger.outcome, 'nothing-new');
    assert.equal(snapshotFiles(t)[0], ledgerBefore);
    assert.ok(logOf(t).at(-1)!.unrecorded.some((u) => u.why === 'actor-differs'));
    assert.deepEqual(readIdentityMap(t.identityMap).entries, {});
  });

  test('rate limit on roster lookup logs placeholder without leaking login and leaves tenant clean', async () => {
    const t = newTenant();
    const g = writeGoverned(withRoster('g1', REVIEWER.login));
    const { fetchFn } = createNetwork(buildRecording('open'), (req) =>
      req.startsWith('GET /users/') ? { status: 429, body: {} } : undefined,
    );
    const r = await collect(CHANGE, t, g, 'tok', createDeps(fetchFn));
    assert.equal(r.ledger.outcome, 'refused');
    assert.equal(r.ledger.reason, `GitHub's rate limit stopped the run at ${userLookup} (HTTP 429)`);
    assert.equal(readFileSync(t.collectionLog, 'utf8').includes(REVIEWER.login), false);
    assert.equal(existsSync(t.identityMap), false);
  });

  test('truncated ledger is refused before any network request', async () => {
    const t = newTenant();
    await collect(CHANGE, t, undefined, 'tok', createDeps(createNetwork(buildRecording('open')).fetchFn));
    const p = ledgerPath(t, CHANGE);
    const lines = readFileSync(p, 'utf8').split('\n').filter((l) => l !== '');
    writeFileSync(p, `${lines.slice(0, -1).join('\n')}\n`);

    const net = createNetwork(buildRecording('open'));
    const r = await collect(CHANGE, t, undefined, 'tok', createDeps(net.fetchFn, 50));
    assert.equal(r.ledger.outcome, 'refused');
    assert.match(r.ledger.reason!, /cut or changed since/);
    assert.deepEqual(net.sent, []);
  });

  test('adding a new policy to governance matches already-recorded changed-paths on the next collect', async () => {
    const t = newTenant();
    // First collect with no policies: records changed-paths (src/checkout.ts)
    const r1 = await collect(CHANGE, t, undefined, 'tok', createDeps(createNetwork(buildRecording('open')).fetchFn, 0));
    assert.equal(r1.ledger.outcome, 'created');
    const before = readLedgerFile(ledgerPath(t, CHANGE)).entries as unknown as readonly TypedEntry[];
    assert.equal(before.some((e) => e.kind === 'policy-match'), false);

    // Second collect adds a policy matching src/checkout.ts
    const govWithPolicy: Governance = {
      ...noGovernedInputs,
      version: 'with-checkout-policy',
      policies: [
        {
          id: 'checkout-guard',
          version: 'v1',
          selector: { paths: ['src/checkout.ts'] },
          text: 'Verify checkout edge cases',
        },
      ],
    };
    const r2 = await collect(CHANGE, t, govWithPolicy, 'tok', createDeps(createNetwork(buildRecording('open')).fetchFn, 100));
    assert.equal(r2.ledger.outcome, 'appended');
    assert.deepEqual(r2.problems, []);

    const after = readLedgerFile(ledgerPath(t, CHANGE)).entries as unknown as readonly TypedEntry[];
    const matches = after.filter((e): e is TypedEntry<'policy-match'> => e.kind === 'policy-match');
    const obligations = after.filter((e): e is TypedEntry<'obligation'> => e.kind === 'obligation');
    assert.equal(matches.length, 1);
    assert.equal(matches[0]!.policy.id, 'checkout-guard');
    assert.equal(obligations.length, 1);
  });
});
