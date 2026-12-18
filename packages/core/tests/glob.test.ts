import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { globMatches, globProblem } from '../src/ledger/glob.ts';

// The policy selector's glob semantics (ADR 0006, Policies, and its 2026-10-15
// amendment): `*` within one path segment, `**` as a whole segment for any number
// of segments, everything else literal and case-sensitive, anchored at the root.

describe('globMatches', () => {
  const cases: [string, string, boolean][] = [
    ['db/migrations/**', 'db/migrations/2026/001.sql', true],
    ['db/migrations/**', 'db/migrations/001.sql', true],
    ['db/migrations/**', 'db/migrations', true],
    ['db/migrations/**', 'db/migrations-old/001.sql', false],
    ['db/migrations/**', 'src/db/migrations/001.sql', false],
    ['**/migrations/*.sql', 'a/b/migrations/001.sql', true],
    ['**/migrations/*.sql', 'migrations/001.sql', true],
    ['**/migrations/*.sql', 'migrations/sub/001.sql', false],
    ['src/*/auth.ts', 'src/api/auth.ts', true],
    ['src/*/auth.ts', 'src/api/v2/auth.ts', false],
    ['src/*.ts', 'src/.ts', true],
    ['*.lock', 'package.lock', true],
    ['*.lock', 'sub/package.lock', false],
    ['src/Auth/**', 'src/auth/login.ts', false],
    ['a.b', 'aXb', false],
    ['src/**/flags/**', 'src/flags/x.ts', true],
    ['src/**/flags/**', 'src/a/b/flags/c/d.ts', true],
  ];
  for (const [glob, path, want] of cases) {
    test(`${glob} ${want ? 'matches' : "doesn't match"} ${path}`, () => assert.equal(globMatches(glob, path), want));
  }
});

describe('globProblem refuses what would read as more than it does', () => {
  const bad: [string, RegExp][] = [
    ['', /empty/],
    ['/db/**', /relative to the repository root/],
    ['db/**/', /empty segment/],
    ['db//x', /empty segment/],
    ['db/mig**', /\*\* must be a whole segment/],
    ['!db/**', /isn't supported/],
    ['db/{a,b}/**', /isn't supported/],
    ['db/?.sql', /isn't supported/],
    ['db/[ab].sql', /isn't supported/],
    ['db\\x', /isn't supported/],
  ];
  for (const [glob, problem] of bad) test(JSON.stringify(glob), () => assert.match(globProblem(glob) ?? '', problem));
  test('a supported glob has no problem', () => assert.equal(globProblem('src/**/flags/*.ts'), null));
});
