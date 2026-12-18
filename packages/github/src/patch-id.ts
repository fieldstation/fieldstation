// A diff's patch ID, as `git patch-id --stable` computes it (git's
// builtin/patch-id.c), so an auditor can reproduce it with git from the same diff.
// Each file's part is hashed with SHA-1 over its lines with whitespace removed,
// `index` lines and hunk line numbers left out, and the files' hashes are summed
// bytewise, so their order doesn't matter. Two changes with the same patch ID make
// the same edits, wherever their lines sit.

import { createHash } from 'node:crypto';

/** The diff's patch ID in hex, or null for a diff with no files, for which git prints none. */
export function patchId(diff: string): string | null {
  const sum = new Uint8Array(20);
  let hash = createHash('sha1');
  const flush = () => {
    const h = hash.digest();
    hash = createHash('sha1');
    let carry = 0;
    for (let i = 0; i < 20; i++) {
      carry += sum[i]! + h[i]!;
      sum[i] = carry & 0xff;
      carry >>= 8;
    }
  };
  let length = 0;
  let before = -1;
  let after = -1;
  let binary = false;
  let preOid = '';
  let postOid = '';

  for (const line of lines(diff)) {
    if (line.startsWith('\\ ') && line.length > 12) continue; // "\ No newline at end of file"
    if (length === 0 && !line.startsWith('diff ')) continue;

    if (before === -1) {
      if (line.startsWith('GIT binary patch') || line.startsWith('Binary files')) {
        binary = true;
        before = 0;
        hash.update(preOid);
        hash.update(postOid);
        flush();
        continue;
      } else if (line.startsWith('index ')) {
        const dots = line.indexOf('..');
        if (dots >= 0) {
          const space = line.indexOf(' ', dots);
          preOid = line.slice('index '.length, dots);
          postOid = line.slice(dots + 2, space < 0 ? line.length - 1 : space);
        }
        continue;
      } else if (line.startsWith('--- ')) {
        before = after = 1;
      } else if (!/^[A-Za-z]/.test(line)) {
        break;
      }
    }

    if (binary) {
      if (line.startsWith('diff ')) {
        binary = false;
        before = -1;
      }
      continue;
    }

    if (before === 0 && after === 0) {
      if (line.startsWith('@@ -')) {
        [before, after] = hunkCounts(line);
        continue;
      }
      if (!line.startsWith('diff ')) break;
      flush();
      before = after = -1;
    }

    if (line[0] === '-' || line[0] === ' ') before--;
    if (line[0] === '+' || line[0] === ' ') after--;
    // git's isspace: space, tab, newline, and carriage return only.
    const stripped = line.replace(/[ \t\n\r]/g, '');
    length += stripped.length;
    hash.update(stripped);
  }
  flush();
  return length === 0 ? null : Buffer.from(sum).toString('hex');
}

/** The diff's lines, each with its newline, as git reads them one at a time. */
function lines(diff: string): string[] {
  return diff.match(/[^\n]*\n|[^\n]+$/g) ?? [];
}

/** A hunk header's line counts, `@@ -a,b +c,d @@`, as git's scan_hunk_header reads them (a missing count is 1). */
function hunkCounts(line: string): [number, number] {
  const m = /^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))?/.exec(line);
  // git leaves the counts as they were when the header doesn't parse; the hunk then ends at once.
  if (m === null) return [0, 0];
  return [m[1] === undefined ? 1 : Number(m[1]), m[2] === undefined ? 1 : Number(m[2])];
}

/** How many files the diff has: its `diff --git` headers. A hunk's lines start with `+`, `-`, or a space, so none is counted. */
export function diffFiles(diff: string): number {
  return (diff.match(/^diff --git /gm) ?? []).length;
}
