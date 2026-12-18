import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { diffFiles, patchId } from '../src/patch-id.ts';

// Golden vectors pinned against `git patch-id --stable` (git 2.54.0).
// Covering text edits, CRLF lines, missing final newline, binary files,
// deletions, mode changes, renames, new files, and whitespace changes.
const EDITS_DIFF =
  'diff --git a/bin.dat b/bin.dat\n' +
  'index ec89d53..f27bd10 100644\n' +
  'Binary files a/bin.dat and b/bin.dat differ\n' +
  'diff --git a/crlf.txt b/crlf.txt\n' +
  'index 0aa0f34..a092d71 100644\n' +
  '--- a/crlf.txt\n' +
  '+++ b/crlf.txt\n' +
  '@@ -1,2 +1,2 @@\n' +
  ' x\r\n' +
  '-y\r\n' +
  '+Y\r\n' +
  'diff --git a/nonl.txt b/nonl.txt\n' +
  'index 20cbb4d..c4fd26e 100644\n' +
  '--- a/nonl.txt\n' +
  '+++ b/nonl.txt\n' +
  '@@ -1 +1 @@\n' +
  '-no newline\n' +
  '\\ No newline at end of file\n' +
  '+no newline still\n' +
  '\\ No newline at end of file\n' +
  'diff --git a/text.txt b/text.txt\n' +
  'index de98044..a7bc997 100644\n' +
  '--- a/text.txt\n' +
  '+++ b/text.txt\n' +
  '@@ -1,3 +1,4 @@\n' +
  ' a\n' +
  '-b\n' +
  '+B\n' +
  ' c\n' +
  '+d\n';

const RENAMES_DIFF =
  'diff --git a/empty.txt b/empty.txt\n' +
  'deleted file mode 100644\n' +
  'index e69de29..0000000\n' +
  'diff --git a/long.txt b/long.txt\n' +
  'old mode 100644\n' +
  'new mode 100755\n' +
  'diff --git a/text.txt b/moved.txt\n' +
  'similarity index 100%\n' +
  'rename from text.txt\n' +
  'rename to moved.txt\n';

const HUNKS_DIFF =
  'diff --git a/long.txt b/long.txt\n' +
  'index aa5e3f8..b136950 100755\n' +
  '--- a/long.txt\n' +
  '+++ b/long.txt\n' +
  '@@ -2,7 +2,7 @@\n' +
  ' 2\n' +
  ' 3\n' +
  ' 4\n' +
  '-5\n' +
  '+five\n' +
  ' 6\n' +
  ' 7\n' +
  ' 8\n' +
  '@@ -147,7 +147,7 @@\n' +
  ' 147\n' +
  ' 148\n' +
  ' 149\n' +
  '-150\n' +
  '+one-fifty\n' +
  ' 151\n' +
  ' 152\n' +
  ' 153\n' +
  'diff --git a/new.bin b/new.bin\n' +
  'new file mode 100644\n' +
  'index 0000000..cc547c9\n' +
  'Binary files /dev/null and b/new.bin differ\n' +
  'diff --git a/new.txt b/new.txt\n' +
  'new file mode 100644\n' +
  'index 0000000..3e75765\n' +
  '--- /dev/null\n' +
  '+++ b/new.txt\n' +
  '@@ -0,0 +1 @@\n' +
  '+new\n';

const WHITESPACE_DIFF =
  'diff --git a/moved.txt b/moved.txt\n' +
  'index a7bc997..ec640ab 100644\n' +
  '--- a/moved.txt\n' +
  '+++ b/moved.txt\n' +
  '@@ -2,3 +2,4 @@ a\n' +
  ' B\n' +
  ' c\n' +
  ' d\n' +
  '+  spaced\tout  \n' +
  'diff --git a/nonl.txt b/nonl.txt\n' +
  'index c4fd26e..e999dd3 100644\n' +
  '--- a/nonl.txt\n' +
  '+++ b/nonl.txt\n' +
  '@@ -1 +1 @@\n' +
  '-no newline still\n' +
  '\\ No newline at end of file\n' +
  '+no newline stillz\n' +
  '\\ No newline at end of file\n';

describe('patch IDs match git patch-id --stable', () => {
  const pinned: [string, string, string, number][] = [
    ['edits', EDITS_DIFF, '28f5a18ac68dd7ee742836dc66b92fba8d8ee792', 4],
    ['renames', RENAMES_DIFF, 'e65f73c20a9bb9cc65fcb3310afd10d9379a6b0a', 3],
    ['hunks', HUNKS_DIFF, '8733eee7b768a7db044357557558fa0f3886f71e', 3],
    ['whitespace', WHITESPACE_DIFF, '3e2de0d21ae45047005eda31d63cb9a6c311a939', 2],
  ];

  for (const [name, diff, id, files] of pinned) {
    test(`${name}: ${id}`, () => {
      assert.equal(patchId(diff), id);
      assert.equal(diffFiles(diff), files);
    });
  }

  test('a diff with no files has no patch ID, as git prints none', () => {
    assert.equal(patchId(''), null);
    assert.equal(diffFiles(''), 0);
  });
});

describe('what a patch ID ignores', () => {
  const file = (name: string, hunk: string) =>
    `diff --git a/${name} b/${name}\nindex 1111111..2222222 100644\n--- a/${name}\n+++ b/${name}\n${hunk}`;
  const a = file('a.txt', '@@ -1,2 +1,2 @@\n x\n-old\n+new\n');
  const b = file('b.txt', '@@ -3 +3,2 @@\n-y\n+y\n+z\n');

  test('the order of the files', () => assert.equal(patchId(a + b), patchId(b + a)));

  test('where the hunk sits, so a change rebased onto a moved base keeps its ID', () => {
    assert.equal(patchId(a), patchId(a.replace('@@ -1,2 +1,2 @@', '@@ -40,2 +52,2 @@')));
  });

  test('the blob IDs on the index line', () => assert.equal(patchId(a), patchId(a.replace('1111111..2222222', 'abcdef0..0fedcba'))));

  test('whitespace within a line', () => assert.equal(patchId(a), patchId(a.replace('+new', '+ n e\tw'))));

  test('but not the content: a different edit has a different ID', () => assert.notEqual(patchId(a), patchId(a.replace('+new', '+newer'))));
});
