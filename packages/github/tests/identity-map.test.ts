import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import { buildLedger, type CollectedInput, type CollectedItem } from '@fieldstationsh/core';

import { mapResponses, type Identity } from '../src/github-mapping.ts';
import { noGovernedInputs } from '../src/governed-file.ts';
import { sha256Hex } from '../src/hash.ts';
import {
  emptyMap,
  identityKey,
  mapProblems,
  namedActorsOnly,
  readIdentityMap,
  resolver,
  updatedMap,
  writeIdentityMap,
  type IdentityMap,
} from '../src/identity-map.ts';
import { newSteps } from '../src/new-steps.ts';
import { buildRecording, CHANGE } from './fixtures.ts';

const dir = mkdtempSync(join(tmpdir(), 'fieldstation-map-'));
after(() => rmSync(dir, { recursive: true, force: true }));

const alice: Identity = { kind: 'account', id: 501, login: 'alice', type: 'User' };
const counter = (...hex: string[]) => () => hex.shift() ?? assert.fail('the random source ran out');
const mapOf = (entries: IdentityMap['entries']): IdentityMap => ({ v: 1, entries });

describe('identity keys', () => {
  test('an account is keyed by host and account ID, so a renamed login keeps the same key', () => {
    assert.equal(identityKey(alice), 'github.com:501');
    assert.equal(identityKey({ ...alice, login: 'alice-renamed' }), 'github.com:501');
  });

  test('a trailer is keyed by its email, lowercased, else by its name, and the two never collide', () => {
    assert.equal(identityKey({ kind: 'trailer', name: 'A', email: 'A@X.example' }), 'trailer:email:a@x.example');
    assert.equal(identityKey({ kind: 'trailer', name: 'a@x.example', email: null }), 'trailer:name:a@x.example');
  });
});

describe('the resolver', () => {
  test('a mapped identity keeps its pseudonym; a new one gets act- and 12 hex digits, stable for the whole run', () => {
    const { actorFor, seen } = resolver(
      mapOf({ 'github.com:501': { actor: 'act-00000000000a', login: 'alice', type: 'User' } }),
      counter('00000000000b'),
    );
    assert.equal(actorFor({ ...alice, login: 'alice-renamed' }), 'act-00000000000a');
    const bob: Identity = { kind: 'account', id: 502, login: 'bob', type: 'User' };
    assert.equal(actorFor(bob), 'act-00000000000b');
    assert.equal(actorFor(bob), 'act-00000000000b');
    assert.deepEqual(seen.get('github.com:501'), { actor: 'act-00000000000a', login: 'alice-renamed', type: 'User' });
  });

  test('a new pseudonym never repeats one the map already holds', () => {
    const { actorFor } = resolver(
      mapOf({ 'github.com:501': { actor: 'act-00000000000a', login: 'alice', type: 'User' } }),
      counter('00000000000a', '00000000000c'),
    );
    assert.equal(actorFor({ kind: 'trailer', name: 'Bot', email: null }), 'act-00000000000c');
  });

  test('a random source that gives anything but 12 hex digits stops the run', () => {
    assert.throws(() => resolver(emptyMap, () => 'xyz').actorFor(alice), /not act- and 12 hex digits/);
  });
});

describe('what the map keeps', () => {
  const mapped = mapOf({ 'github.com:501': { actor: 'act-00000000000a', login: 'alice', type: 'User' } });

  test('a new identity is kept only when its pseudonym is in keep; a mapped one updates as last seen', () => {
    const { actorFor, seen } = resolver(mapped, counter('00000000000b', '00000000000c'));
    actorFor({ ...alice, login: 'alice2' });
    const kept = actorFor({ kind: 'account', id: 502, login: 'bob', type: 'User' });
    actorFor({ kind: 'account', id: 503, login: 'carol', type: 'User' });
    assert.deepEqual(
      updatedMap(mapped, seen, new Set([kept])),
      mapOf({
        'github.com:501': { actor: 'act-00000000000a', login: 'alice2', type: 'User' },
        'github.com:502': { actor: 'act-00000000000b', login: 'bob', type: 'User' },
      }),
    );
  });

  test('actor items nothing else names are dropped', () => {
    const at = { basis: 'platform-recorded', clock: 'github', time: '2026-12-10T12:00:00Z' } as const;
    const actor = (id: string): CollectedItem => ({ type: 'actor', id, account: 'user', app: null });
    const found: CollectedItem[] = [
      ...['act-1', 'act-2', 'act-3', 'act-4', 'act-unnamed'].map(actor),
      { type: 'review', id: 'rv-1', reviewer: 'act-1', state: 'approved', commit: 'a'.repeat(40), dismisses: null, dismissedBy: null, at },
      { type: 'review', id: 'rv-1-dismissed', reviewer: 'act-1', state: 'dismissed', commit: null, dismisses: 'rv-1', dismissedBy: 'act-2', at },
      { type: 'participant', id: 'pa-author', role: 'author', actor: 'act-3', source: 'platform', detail: 'PR author', at },
      { type: 'merge', id: 'mg-1', by: 'act-4', headAtMerge: 'a'.repeat(40), landed: 'a'.repeat(40), method: 'fast-forward', relation: 'same-commit', at },
    ];
    const input: CollectedInput = {
      change: CHANGE,
      tenant: { id: 't', governed: noGovernedInputs },
      steps: [{ kind: 'collection', id: 'run-000000000001', start: at.time, end: at.time, head: 'a'.repeat(40), found, unreached: [] }],
    };
    const { input: kept, named } = namedActorsOnly(input);
    assert.deepEqual([...named].sort(), ['act-1', 'act-2', 'act-3', 'act-4']);
    assert.deepEqual(
      kept.steps[0]!.kind === 'collection' && kept.steps[0]!.found.filter((i) => i.type === 'actor').map((i) => (i as { id: string }).id),
      ['act-1', 'act-2', 'act-3', 'act-4'],
    );
  });

  test('re-collecting after erasing the identity map adds no one back', () => {
    const responses = buildRecording('merge');
    let n = 0;
    const random = () => (++n).toString(16).padStart(12, '0');
    const run = (map: IdentityMap, id: string) => {
      const r = resolver(map, random);
      const f = mapResponses(CHANGE, responses, r.actorFor);
      return { r, step: { kind: 'collection' as const, id, start: '2026-12-10T12:00:00Z', end: '2026-12-10T12:00:00Z', head: f.head, found: f.found, unreached: f.unreached } };
    };
    const asInput = (...steps: CollectedInput['steps']): CollectedInput => ({ change: CHANGE, tenant: { id: 't', governed: noGovernedInputs }, steps });

    const first = run(emptyMap, 'run-000000000001');
    const { input, named } = namedActorsOnly(asInput(first.step));
    const map = updatedMap(emptyMap, first.r.seen, named);
    assert.ok(Object.keys(map.entries).length > 0);

    const ledger = buildLedger(input, { sha256Hex, recordedBy: 'test' });
    const again = run(emptyMap, 'run-000000000002');
    const offered = namedActorsOnly(newSteps(ledger.entries, asInput(first.step, again.step), sha256Hex).input);
    assert.deepEqual([...offered.named], []);
    assert.deepEqual(updatedMap(emptyMap, again.r.seen, offered.named), emptyMap);
  });
});

describe('the file on disk', () => {
  const valid = mapOf({
    'trailer:email:a@x.example': { actor: 'act-000000000002', name: 'A', email: 'a@x.example' },
    'github.com:501': { actor: 'act-000000000001', login: 'alice', type: 'User' },
  });

  test('missing file reads as empty; written map reads back with sorted keys and 0600 permissions', () => {
    const path = join(dir, 'map.json');
    assert.deepEqual(readIdentityMap(path), emptyMap);
    writeIdentityMap(path, valid);
    assert.deepEqual(readIdentityMap(path), valid);
    assert.deepEqual(Object.keys((JSON.parse(readFileSync(path, 'utf8')) as IdentityMap).entries), ['github.com:501', 'trailer:email:a@x.example']);
    if (process.platform !== 'win32') {
      assert.equal(statSync(path).mode & 0o777, 0o600);
    }
  });

  test('malformed maps are refused on read and never written', () => {
    const path = join(dir, 'bad.json');
    const twice = mapOf({ ...valid.entries, 'github.com:502': { actor: 'act-000000000001', login: 'bob', type: 'User' } });
    assert.match(mapProblems(twice).join('\n'), /mapped twice/);
    assert.match(mapProblems(mapOf({ 'gh:1': { actor: 'act-000000000001', login: 'x', type: 'User' } })).join('\n'), /not github\.com/);
    assert.match(mapProblems(mapOf({ 'github.com:1': { actor: 'act-1', login: 'x', type: 'User' } })).join('\n'), /12 hex/);
    assert.deepEqual(mapProblems({ v: 2, entries: {} }), ['not { v: 1, entries }']);
    writeFileSync(path, JSON.stringify(twice));
    assert.throws(() => readIdentityMap(path), /not a well-formed identity map/);
    writeIdentityMap(path, valid);
    assert.throws(() => writeIdentityMap(path, twice), /refusing/);
    assert.deepEqual(readIdentityMap(path), valid);
  });
});
