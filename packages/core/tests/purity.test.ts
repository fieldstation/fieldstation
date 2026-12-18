import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { findPurityViolations } from './purity.ts';

// The guard from ADR 0002: core/src may not reach outside itself, read the clock,
// use randomness, run code from strings, depend on the host locale, or schedule
// work. Time and identifiers are passed in by the caller. The guard checks a
// listed set of constructs; the known gaps below are part of that record.

const root = '/repo/packages/core/src';
const file = `${root}/grading/example.ts`;

function rules(source: string): string[] {
  return findPurityViolations(file, source, root).map((v) => v.rule);
}

describe('purity guard flags', () => {
  const cases: [name: string, source: string, rule: string][] = [
    ['a Node built-in import', `import { readFileSync } from 'node:fs';`, 'non-relative-import'],
    ['a bare package import', `import ts from 'typescript';`, 'non-relative-import'],
    ['a type-only package import', `import type { Foo } from '@pilotbook/cli';`, 'non-relative-import'],
    ['a re-export from a package', `export { x } from 'node:path';`, 'non-relative-import'],
    ['a relative import that leaves core', `import { x } from '../../../cli/src/x.ts';`, 'import-outside-core'],
    ['a dynamic import', `await import('node:fs');`, 'non-relative-import'],
    ['a dynamic import with a computed specifier', `await import(name);`, 'non-literal-import'],
    ['an import type in a type position', `let x: import('node:fs').Stats;`, 'non-relative-import'],
    ['a require call', `const fs = require('fs');`, 'require'],
    ['Date construction', `const now = new Date();`, 'clock'],
    ['Date called as a function', `const now = Date();`, 'clock'],
    ['Date.now', `const now = Date.now();`, 'clock'],
    ['Date.now taken by reference', `const clock = Date['now'];`, 'clock'],
    ['Date aliased, then constructed', `const Clock = Date; const t = new Clock().getTime();`, 'clock'],
    ['Date passed as a value', `const now = Reflect.construct(Date, []);`, 'clock'],
    ['a Date parameter, since Date methods read the host time zone', `function hour(d: Date): number { return d.getHours(); }`, 'clock'],
    ['Math.random', `const r = Math.random();`, 'randomness'],
    ['Math.random by string key', `const r = Math['random']();`, 'randomness'],
    ['random destructured from Math', `const { random } = Math; const r = random();`, 'randomness'],
    ['Math aliased', `const M = Math; const r = M.random();`, 'randomness'],
    ['Math with a computed key', `const r = Math[name]();`, 'randomness'],
    ['Math passed as a value', `const r = Reflect.get(Math, 'random')();`, 'randomness'],
    ['eval', `const now = eval('Date.now()');`, 'dynamic-code'],
    ['indirect eval', `const now = (0, eval)('Date.now()');`, 'dynamic-code'],
    ['the Function constructor', `const f = new Function('return Date.now()');`, 'dynamic-code'],
    ['the Function constructor reached through a function value', `const f = (() => {}).constructor('return this');`, 'dynamic-code'],
    ['constructor by string key', `const f = g['constructor'];`, 'dynamic-code'],
    ['localeCompare', `names.sort((a, b) => a.localeCompare(b));`, 'locale'],
    ['toLocaleString', `const s = n.toLocaleString();`, 'locale'],
    ['a locale method by string key', `const s = n['toLocaleString']();`, 'locale'],
    ['a locale method destructured', `const { localeCompare } = String.prototype;`, 'locale'],
    ['Intl', `const c = new Intl.Collator();`, 'locale'],
    ['crypto', `const id = crypto.randomUUID();`, 'forbidden-global'],
    ['performance', `const t = performance.now();`, 'forbidden-global'],
    ['setTimeout', `setTimeout(() => {}, 0);`, 'forbidden-global'],
    ['setInterval', `setInterval(() => {}, 10);`, 'forbidden-global'],
    ['globalThis', `const g = globalThis;`, 'forbidden-global'],
    ['WeakRef', `const r = new WeakRef(o);`, 'forbidden-global'],
    ['FinalizationRegistry', `const r = new FinalizationRegistry(() => {});`, 'forbidden-global'],
    // Node globals. Under core's ES-only lib they also fail to type-check, unless a
    // directive or an ambient declaration (flagged below) brings their types in.
    ['process', `const home = process.env.HOME;`, 'forbidden-global'],
    ['fetch', `const r = await fetch('https://example.com');`, 'forbidden-global'],
    ['fetch taken by reference', `const get = fetch;`, 'forbidden-global'],
    ['Buffer', `const b = Buffer.from('x');`, 'forbidden-global'],
    ['global', `const g = global;`, 'forbidden-global'],
    ['setImmediate', `setImmediate(() => {});`, 'forbidden-global'],
    ['clearImmediate', `clearImmediate(handle);`, 'forbidden-global'],
    ['queueMicrotask', `queueMicrotask(() => {});`, 'forbidden-global'],
    ['clearTimeout', `clearTimeout(handle);`, 'forbidden-global'],
    ['clearInterval', `clearInterval(handle);`, 'forbidden-global'],
    ['require taken by reference', `const load = require;`, 'require'],
    ['import.meta', `const here = import.meta.url;`, 'forbidden-global'],
    // Ways to make tsc accept an API the ES-only lib doesn't have.
    ['a triple-slash types directive', `/// <reference types="node" />\nexport const x = 1;`, 'reference-directive'],
    ['a triple-slash lib directive', `/// <reference lib="dom" />\nexport const x = 1;`, 'reference-directive'],
    ['a triple-slash path directive', `/// <reference path="./node.d.ts" />\nexport const x = 1;`, 'reference-directive'],
    ['a triple-slash no-default-lib directive', `/// <reference no-default-lib="true" />\nexport const x = 1;`, 'reference-directive'],
    ['a triple-slash directive without spaces', `///<reference types="node"/>\nexport const x = 1;`, 'reference-directive'],
    ['an ambient variable declaration', `declare const navigator: { language: string };`, 'ambient-declaration'],
    ['an ambient global block', `declare global { interface Window { x: number } }`, 'ambient-declaration'],
    ['an ambient module declaration', `declare module 'node:fs' {}`, 'ambient-declaration'],
    ['@ts-ignore', `// @ts-ignore\nconst l = navigator.language;`, 'type-check-suppressed'],
    ['@ts-expect-error', `/* @ts-expect-error */ const l = navigator.language;`, 'type-check-suppressed'],
    ['@ts-nocheck', `// @ts-nocheck\nexport const x = 1;`, 'type-check-suppressed'],
  ];

  for (const [name, source, rule] of cases) {
    test(name, () => {
      assert.deepEqual(rules(source), [rule]);
    });
  }
});

describe('purity guard allows', () => {
  const cases: [name: string, source: string][] = [
    ['a relative import inside core', `import { assertNever } from '../assert-never.ts';`],
    ['a time passed in by the caller as an ISO 8601 string', `export function isAfter(a: string, b: string): boolean { return a > b; }`],
    ['Math functions other than random', `const m = Math.max(1, 2);`],
    ['Math functions other than random by string key', `const m = Math['max'](1, 2);`],
    ['sorting by code unit, without a locale', `names.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));`],
    [
      'forbidden names used as property names',
      `const o = { crypto: 1, performance: 2, Date: 3, Math: 4 }; o.crypto; o.Date; type T = { setTimeout: number; eval: string };`,
    ],
  ];

  for (const [name, source] of cases) {
    test(name, () => {
      assert.deepEqual(rules(source), []);
    });
  }
});

// Gaps the guard doesn't close. Each is pinned so that closing it, or widening it,
// is a visible change. ADR 0002 lists them.
describe('purity guard does not catch (known gaps)', () => {
  const cases: [name: string, source: string][] = [
    ['a computed key on an arbitrary object', `const k = 'construct' + 'or'; const f = g[k]('return this');`],
    // A stack trace holds host file paths. Not banned, since `stack` is a common name for a local.
    ['an error stack trace', `const s = new Error('x').stack;`],
    // A Node global that isn't on the list is caught only by tsc under the ES-only lib.
    // The guard flags the ways to bring its types in (directives, ambient declarations,
    // suppression comments), not loosening packages/core/tsconfig.json itself.
    ['a Node global not on the list', `const l = navigator.language;`],
  ];

  for (const [name, source] of cases) {
    test(name, () => {
      assert.deepEqual(rules(source), []);
    });
  }
});

test('core/src has no purity violations', () => {
  const srcDir = fileURLToPath(new URL('../src/', import.meta.url));
  const files = readdirSync(srcDir, { recursive: true, withFileTypes: true })
    .filter((entry) => !entry.isDirectory())
    .map((entry) => join(entry.parentPath, entry.name));

  // Guard against passing vacuously if the path is wrong.
  assert.ok(files.length > 0, `no files found under ${srcDir}`);
  // tsc also compiles .mts, .cts, and .tsx, and Node runs .js next to a .d.ts, so
  // any other file here would be code the guard reads under the wrong rules or not at all.
  assert.deepEqual(
    files.filter((path) => !path.endsWith('.ts')),
    [],
    'core/src holds only .ts files',
  );

  const violations = files.flatMap((path) => findPurityViolations(path, readFileSync(path, 'utf8'), srcDir));
  assert.deepEqual(violations, []);
});
