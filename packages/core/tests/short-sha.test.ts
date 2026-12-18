import assert from 'node:assert/strict';
import { test } from 'node:test';
import { markdown } from '../src/report/markdown.ts';

// docs/auditor-report.md, Values and spellings: outside question 1, a commit SHA question 1 lists in full is written
// as its first 12 digits, unless another listed SHA shares them. Any other SHA is written in full.

const a = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
const b = 'b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0';

test('a SHA question 1 lists in full is written as its first 12 digits elsewhere', () => {
  assert.equal(markdown('test', [a, b]).sha(a), '`a1b2c3d4e5f6`');
});

test("a SHA question 1 doesn't list is written in full", () => {
  assert.equal(markdown('test', [a]).sha(b), `\`${b}\``);
  assert.equal(markdown('test').sha(a), `\`${a}\``);
});

test('two listed SHAs that share their first 12 digits are both written in full', () => {
  const a2 = `${a.slice(0, 12)}${'0'.repeat(28)}`;
  const m = markdown('test', [a, a2, b]);
  assert.equal(m.sha(a), `\`${a}\``);
  assert.equal(m.sha(a2), `\`${a2}\``);
  assert.equal(m.sha(b), '`b0b0b0b0b0b0`');
});

test('a SHA listed twice is still shortened', () => {
  assert.equal(markdown('test', [a, a]).sha(a), '`a1b2c3d4e5f6`');
});
