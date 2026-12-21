import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import type { Governance } from '@fieldstationsh/core';

import { appendRunToLog, headsNotInLedger, readCollectionLog, readCollectionLogFile, runProblems, userLookup } from '../src/collection-log.ts';
import type { GitHubResponse } from '../src/github-mapping.ts';
import { noGovernedInputs, readGovernedFile, resolveRoster, rosterLookups } from '../src/governed-file.ts';
import { emptyMap, resolver } from '../src/identity-map.ts';
import { ledgerPath, lockTenant, openTenant } from '../src/tenant.ts';
import { CHANGE, withRoster } from './fixtures.ts';

const base = mkdtempSync(join(tmpdir(), 'fieldstation-tenant-'));
after(() => rmSync(base, { recursive: true, force: true }));

describe('tenant directory and lock', () => {
  test('first run requires tenant-id and persists it; moving the directory preserves it', () => {
    const root = join(base, 'a');
    assert.throws(() => openTenant(root, undefined), /--tenant-id on the first run/);
    assert.equal(existsSync(root), false);

    const t = openTenant(root, 'acme');
    assert.deepEqual(t, {
      root,
      id: 'acme',
      identityMap: join(root, 'identity-map.json'),
      collectionLog: join(root, 'collection-log.jsonl'),
    });
    assert.equal(readFileSync(join(root, 'tenant.json'), 'utf8'), '{"v":1,"id":"acme"}\n');
    assert.equal(openTenant(root, undefined).id, 'acme');
    assert.throws(() => openTenant(root, 'other'), /tenant acme's directory, not other's/);

    const moved = join(base, 'a-moved');
    renameSync(root, moved);
    assert.equal(openTenant(moved, undefined).id, 'acme');
  });

  test('rejects invalid tenant IDs and traversal segments in ledgerPath', () => {
    for (const id of ['', '../x', 'a/b', '.hidden', 'x'.repeat(65)]) {
      assert.throws(() => openTenant(join(base, 'bad-id'), id), /--tenant-id/, id);
    }
    const t = openTenant(join(base, 'paths'), 'acme');
    assert.equal(ledgerPath(t, CHANGE), join(base, 'paths', 'ledgers', 'github.com', 'acme', 'shop', '12.jsonl'));
    for (const bad of [{ owner: '..' }, { repo: 'a/b' }, { repo: '.' }, { host: '' }, { number: 0 }]) {
      assert.throws(() => ledgerPath(t, { ...CHANGE, ...bad }), JSON.stringify(bad));
    }
  });

  test('exclusive tenant lock blocks concurrent runs until released', () => {
    const t = openTenant(join(base, 'locked'), 'acme');
    const release = lockTenant(t);
    assert.throws(() => lockTenant(t), /another run holds the tenant directory/);
    release();
    lockTenant(t)();
  });
});

describe('collection log hash chain and zero-PII enforcement', () => {
  const runRecord = (id: string, headSeq = 0, headHash = 'a'.repeat(64)) => ({
    run: { id, start: '2026-12-10T12:00:00Z', end: '2026-12-10T12:00:01Z' },
    change: CHANGE,
    sources: [{ request: 'GET /repos/acme/shop/pulls/12', result: 'ok' as const, status: 200, actor: null }],
    unrecorded: [],
    ledger: { outcome: 'created' as const, entries: headSeq + 1, reason: null, head: { seq: headSeq, hash: headHash } },
  });

  test('appends hash-chained JCS entries, detects tampering, and tracks missing ledger heads', () => {
    const logPath = join(base, 'log.jsonl');
    const e0 = appendRunToLog(logPath, 'acme', runRecord('run-000000000001', 2), 'test');
    const e1 = appendRunToLog(logPath, 'acme', { ...runRecord('run-000000000002', 2), ledger: { outcome: 'nothing-new', entries: 0, reason: null, head: { seq: 2, hash: 'a'.repeat(64) } } }, 'test');
    assert.equal(e0.seq, 0);
    assert.equal(e0.prev, null);
    assert.equal(e1.seq, 1);
    assert.equal(e1.prev, e0.hash);

    const read = readCollectionLogFile(logPath);
    assert.deepEqual(read.errors, []);
    assert.equal(read.entries.length, 2);

    // Tamper detection
    const tampered = readFileSync(logPath, 'utf8').replace('run-000000000001', 'run-000000000009');
    const bad = readCollectionLog(tampered);
    assert.ok(bad.errors.some((e) => e.kind === 'hash-mismatch'));

    // Head check against truncated ledger
    const missing = headsNotInLedger(read.entries, CHANGE, []);
    assert.equal(missing.length, 2);
  });

  test('refuses personal data in logged source requests (e.g. raw /users/<login>)', () => {
    const problems = runProblems({
      run: { id: 'run-000000000001', start: '2026-12-10T12:00:00Z', end: '2026-12-10T12:00:00Z' },
      change: CHANGE,
      sources: [{ request: 'GET /users/alice', result: 'ok', status: 200, actor: 'act-000000000001' }],
      unrecorded: [],
      ledger: { outcome: 'refused', entries: 0, reason: 'stopped', head: null },
    });
    assert.ok(problems.some((p) => p.includes(userLookup)));
  });
});

describe('governed file and roster resolution', () => {
  const file = (name: string, content: unknown) => {
    const p = join(base, name);
    writeFileSync(p, JSON.stringify(content));
    return p;
  };
  const userResp = (id: number, login: string, type = 'User'): GitHubResponse => ({ status: 200, body: { id, login, type } });
  const counter = () => {
    let n = 0;
    return () => (++n).toString(16).padStart(12, '0');
  };

  test('reads valid governed files including optional claims section and rejects invalid logins', () => {
    const withClaims: Governance = {
      ...withRoster('g1', 'alice', 'renovate[bot]'),
      claims: { places: ['pr-body'], checkboxes: [{ id: 'qa', text: 'Verified on staging' }], grammar: 'claims-table-1' },
    };
    assert.deepEqual(readGovernedFile(file('gov-ok.json', withClaims)), withClaims);
    assert.deepEqual(readGovernedFile(file('gov-none.json', noGovernedInputs)), noGovernedInputs);
    assert.throws(() => readGovernedFile(file('gov-bad-login.json', withRoster('g1', '../bad'))), /is not a GitHub login/);
  });

  test('resolves roster logins to pseudonyms without leaking logins into sources or problems', () => {
    const g = withRoster('g1', 'alice', 'missing-user');
    assert.deepEqual([...rosterLookups(g)], [
      ['alice', 'GET /users/alice'],
      ['missing-user', 'GET /users/missing-user'],
    ]);
    const res = resolveRoster(
      g,
      new Map([
        ['GET /users/alice', userResp(1, 'alice')],
        ['GET /users/missing-user', { status: 404, body: null }],
      ]),
      resolver(emptyMap, counter()).actorFor,
    );
    assert.equal(res.governed.roster[0]!.actor, 'act-000000000001');
    assert.deepEqual(res.problems, ["roster entry 2 doesn't resolve to a GitHub account"]);
    assert.equal(JSON.stringify(res.sources).includes('alice'), false);
    assert.equal(JSON.stringify(res.sources).includes('missing-user'), false);
    assert.equal(res.sources[0]!.request, userLookup);
  });
});
