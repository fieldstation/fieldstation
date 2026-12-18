import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import { claimRowTexts, declaredBasis, declaredRevision, readCheckboxes, readClaimsTable, type TableRead, type TableRow } from '../src/claims/read.ts';

// The two shapes ADR 0016 reads in a governed place: the claims table
// (`claims-table-1`), which a grammar parses and refuses when malformed, and
// fixed-text checkboxes the tenant names. Nothing is read by convention: the
// only regexes over free text find links inside a How shown cell the grammar
// located, for resolution against recorded data later.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');

const header = '| Claim | Outcome | How shown | Revision |';
const separator = '|---|---|---|---|';
const body = (...lines: string[]) => lines.join('\n');
const table = (...rows: string[]) => body('## Claims', header, separator, ...rows);
const read = (text: string) => readClaimsTable(text, 'claims-table-1');
const rowsOf = (r: TableRead): readonly TableRow[] => {
  assert.equal(r.kind, 'read');
  return r.kind === 'read' ? r.rows : [];
};
const only = (r: TableRead) => {
  const rows = rowsOf(r);
  assert.equal(rows.length, 1);
  return rows[0]!;
};

describe('the claims table (ADR 0016, claims-table-1)', () => {
  test('a well-formed row is a claim with its outcome, cells, and position', () => {
    const rows = rowsOf(read(table('| CI passes | pass | [CI run](https://github.com/acme/pay/actions/runs/7) | abc1234 |', '| Docs build | fail | `npm run docs` | uncommitted |')));
    assert.deepEqual(rows, [
      {
        kind: 'claim',
        position: 1,
        text: '| CI passes | pass | [CI run](https://github.com/acme/pay/actions/runs/7) | abc1234 |',
        value: 'reported-pass',
        claim: 'CI passes',
        howShown: '[CI run](https://github.com/acme/pay/actions/runs/7)',
        urls: ['https://github.com/acme/pay/actions/runs/7'],
        revision: 'abc1234',
        basis: null,
      },
      { kind: 'claim', position: 2, text: '| Docs build | fail | `npm run docs` | uncommitted |', value: 'reported-failure', claim: 'Docs build', howShown: '`npm run docs`', urls: [], revision: 'uncommitted', basis: null },
    ]);
  });

  test('the outcomes read as claim values: pass, fail, not assessed', () => {
    const value = (outcome: string) => {
      const row = only(read(table(`| X | ${outcome} | shown | - |`)));
      return row.kind === 'claim' ? row.value : row.reason;
    };
    assert.equal(value('pass'), 'reported-pass');
    assert.equal(value('fail'), 'reported-failure');
    assert.equal(value('not assessed'), 'blocked-or-not-assessed');
    // Case and a code span don't change a word; nothing else is accepted.
    assert.equal(value('`Pass`'), 'reported-pass');
    assert.equal(value('NOT ASSESSED'), 'blocked-or-not-assessed');
    assert.equal(value('passed'), 'unknown-outcome');
    assert.equal(value('not  assessed'), 'unknown-outcome');
    assert.equal(value('✅'), 'unknown-outcome');
  });

  test('a row with no outcome is refused, with its position and reason', () => {
    const rows = rowsOf(read(table('| A | pass | shown | - |', '| B |  | shown | - |')));
    assert.deepEqual(rows[1], { kind: 'refused', position: 2, text: '| B |  | shown | - |', reason: 'no-outcome' });
  });

  test('a row with an unknown outcome is refused', () => {
    assert.deepEqual(only(read(table('| A | probably | shown | - |'))), { kind: 'refused', position: 1, text: '| A | probably | shown | - |', reason: 'unknown-outcome' });
  });

  test('a row with the wrong number of cells is refused', () => {
    assert.equal((only(read(table('| A | pass | shown |'))) as { reason: string }).reason, 'cell-count');
    assert.equal((only(read(table('| A | pass | shown | - | extra |'))) as { reason: string }).reason, 'cell-count');
  });

  test('a row with an empty Claim is refused', () => {
    assert.equal((only(read(table('|  | pass | shown | - |'))) as { reason: string }).reason, 'empty-claim');
  });

  test('row refusals apply in order: cell count, then outcome, then an empty claim', () => {
    // Each pair that can both match expects the earlier rule.
    assert.equal((only(read(table('|  |  | shown |'))) as { reason: string }).reason, 'cell-count');
    assert.equal((only(read(table('| A | maybe |'))) as { reason: string }).reason, 'cell-count');
    assert.equal((only(read(table('|  |  | shown | - |'))) as { reason: string }).reason, 'no-outcome');
    assert.equal((only(read(table('|  | maybe | shown | - |'))) as { reason: string }).reason, 'unknown-outcome');
  });

  test('an escaped pipe stays inside its cell', () => {
    const row = only(read(table('| a \\| b | pass | shown | - |')));
    assert.equal(row.kind, 'claim');
    assert.equal(row.kind === 'claim' ? row.claim : '', 'a \\| b');
  });

  test('the optional fifth column, Basis, is read as declared; four or five columns, in this order, and no others', () => {
    const row = only(read(body('## Claims', '| Claim | Outcome | How shown | Revision | Basis |', '|---|---|---|---|---|', '| A | pass | shown | - | `assertion-only` |')));
    assert.equal(row.kind === 'claim' ? row.basis : '', 'assertion-only');
    assert.deepEqual(read(body('## Claims', '| Claim | How shown | Basis | Revision |', separator, '| A | shown | none | - |')), { kind: 'refused', reason: 'wrong-columns' });
    assert.deepEqual(read(body('## Claims', '| Claim | Outcome | Revision | How shown |', separator, '| A | pass | - | shown |')), { kind: 'refused', reason: 'wrong-columns' });
    assert.deepEqual(read(body('## Claims', '| Claim | Outcome | How shown | Revision | Notes |', '|---|---|---|---|---|', '| A | pass | shown | - | x |')), { kind: 'refused', reason: 'wrong-columns' });
    // Headings compare without case, as the pr-claims check does.
    assert.equal(only(read(body('## Claims', '| claim | OUTCOME | How Shown | revision |', separator, '| A | pass | shown | - |'))).kind, 'claim');
  });

  test("this repository's current table, with no Outcome column, is refused whole", () => {
    const current = body('## Claims', '| Claim | How shown | Basis | Revision |', separator, '| CI passes | [CI run](https://github.com/x/y/actions/runs/1) | artifact-with-claim | 81d059e |');
    assert.deepEqual(read(current), { kind: 'refused', reason: 'wrong-columns' });
  });

  test('a table with no separator row under its header is refused whole', () => {
    assert.deepEqual(read(body('## Claims', header, '| A | pass | shown | - |')), { kind: 'refused', reason: 'no-separator' });
    assert.deepEqual(read(body('## Claims', header, '|---|---|---|', '| A | pass | shown | - |')), { kind: 'refused', reason: 'no-separator' });
    assert.deepEqual(read(body('## Claims', header)), { kind: 'refused', reason: 'no-separator' });
  });

  test('wrong columns are reported before a missing separator', () => {
    assert.deepEqual(read(body('## Claims', '| Claim | How shown |', '| A | shown |')), { kind: 'refused', reason: 'wrong-columns' });
  });

  test('no Claims heading is not found, which is not a refusal', () => {
    assert.deepEqual(read(body('## Summary', header, separator, '| A | pass | shown | - |')), { kind: 'not-found' });
    assert.deepEqual(read(''), { kind: 'not-found' });
    // Only a level-2 heading named Claims.
    assert.deepEqual(read(body('### Claims', header, separator, '| A | pass | shown | - |')), { kind: 'not-found' });
    assert.deepEqual(read(body('## Claims made', header, separator, '| A | pass | shown | - |')), { kind: 'not-found' });
  });

  test('a Claims heading with no table under it is refused', () => {
    assert.deepEqual(read(body('## Claims', 'Nothing to claim.', '## Not shown', header, separator, '| A | pass | shown | - |')), { kind: 'refused', reason: 'no-table' });
  });

  test('two Claims headings are refused whole, never one picked', () => {
    assert.deepEqual(read(body(table('| A | pass | shown | - |'), '## claims', header, separator, '| B | pass | shown | - |')), { kind: 'refused', reason: 'more-than-one-section' });
    // Before every other refusal of the table.
    assert.deepEqual(read(body('## Claims', 'prose', '## Claims', 'prose')), { kind: 'refused', reason: 'more-than-one-section' });
  });

  test('two tables in the section are refused whole, before their columns are checked', () => {
    assert.deepEqual(read(body(table('| A | pass | shown | - |'), '', header, separator, '| B | pass | shown | - |')), { kind: 'refused', reason: 'more-than-one-table' });
    assert.deepEqual(read(body(table('| A | pass | shown | - |'), '', '| Other |', '|---|')), { kind: 'refused', reason: 'more-than-one-table' });
  });

  test('the section ends at the next level-1 or level-2 heading, and a level-3 heading stays inside it', () => {
    assert.equal(rowsOf(read(body(table('| A | pass | shown | - |'), '## Not shown', '| x | y |'))).length, 1);
    assert.equal(rowsOf(read(body(table('| A | pass | shown | - |'), '# Next', '| x | y |'))).length, 1);
    assert.deepEqual(read(body(table('| A | pass | shown | - |'), '### Detail', '| x | y |')), { kind: 'refused', reason: 'more-than-one-table' });
  });

  test('a table with a header and separator and no rows is read, with no claims', () => {
    assert.deepEqual(read(body('## Claims', header, separator)), { kind: 'read', rows: [] });
  });

  test('CRLF line endings read as LF', () => {
    const row = only(read(table('| A | pass | shown | - |').replaceAll('\n', '\r\n')));
    assert.equal(row.kind === 'claim' ? row.text : '', '| A | pass | shown | - |');
  });

  test('nothing inside a fenced code block or an HTML comment is read', () => {
    // A PR quoting the format, or a template's commented-out guidance, is not a claim.
    assert.deepEqual(read(body('```markdown', table('| A | pass | shown | - |'), '```')), { kind: 'not-found' });
    assert.deepEqual(read(body('~~~~', table('| A | pass | shown | - |'), '~~~', 'still fenced', '~~~~')), { kind: 'not-found' });
    assert.deepEqual(read(body('<!--', table('| A | pass | shown | - |'), '-->')), { kind: 'not-found' });
    // An unclosed comment hides the rest, as it does when rendered.
    assert.deepEqual(read(body('<!-- guidance', table('| A | pass | shown | - |'))), { kind: 'not-found' });
    // A heading after the fence still counts, and a comment inside a row is dropped from it.
    const after = read(body('```', '## Claims', '```', table('| A <!-- hidden --> | pass | shown | - |')));
    assert.deepEqual(only(after), { kind: 'claim', position: 1, text: '| A  | pass | shown | - |', value: 'reported-pass', claim: 'A', howShown: 'shown', urls: [], revision: '-', basis: null });
  });
});

describe('links in How shown (located by the grammar, resolved later)', () => {
  const urls = (cell: string) => {
    const row = only(read(table(`| A | pass | ${cell} | - |`)));
    return row.kind === 'claim' ? row.urls : [];
  };

  test('Markdown links, autolinks, and bare URLs, in order, each once', () => {
    assert.deepEqual(urls('[run](https://github.com/a/b/actions/runs/1) and <https://ci.example/2>, see https://github.com/a/b/runs/3.'), [
      'https://github.com/a/b/actions/runs/1',
      'https://ci.example/2',
      'https://github.com/a/b/runs/3',
    ]);
    assert.deepEqual(urls('[x](https://e.example/1) [y](https://e.example/1)'), ['https://e.example/1']);
  });

  test('text with no link has none, and only http and https are links', () => {
    assert.deepEqual(urls('`npm test` passes'), []);
    assert.deepEqual(urls('ftp://e.example/x file:///tmp/x'), []);
  });
});

describe('declared values: recognized forms only, never free text (ADR 0016)', () => {
  test('a declared basis is an evidence basis, or other', () => {
    assert.equal(declaredBasis('artifact-with-claim'), 'artifact-with-claim');
    assert.equal(declaredBasis('`none`'), 'none');
    assert.equal(declaredBasis('observed'), 'other');
    assert.equal(declaredBasis('checked by Jane'), 'other');
    assert.equal(declaredBasis(''), 'other');
  });

  test('a declared revision is a hex SHA or prefix, uncommitted, unknown, or -, else other', () => {
    assert.equal(declaredRevision('abc1234'), 'abc1234');
    assert.equal(declaredRevision('`ABC1234`'), 'abc1234');
    assert.equal(declaredRevision('a'.repeat(40)), 'a'.repeat(40));
    assert.equal(declaredRevision('uncommitted'), 'uncommitted');
    assert.equal(declaredRevision('unknown'), 'unknown');
    assert.equal(declaredRevision('-'), '-');
    assert.equal(declaredRevision('abc123'), 'other');
    assert.equal(declaredRevision('a'.repeat(41)), 'other');
    assert.equal(declaredRevision('tested by Jane on staging'), 'other');
    assert.equal(declaredRevision(''), 'other');
  });

  test("a row's revision and basis are their declared forms", () => {
    const row = only(read(body('## Claims', '| Claim | Outcome | How shown | Revision | Basis |', '|---|---|---|---|---|', '| A | pass | shown | on Jane\'s laptop | trust me |')));
    assert.equal(row.kind === 'claim' ? row.revision : '', 'other');
    assert.equal(row.kind === 'claim' ? row.basis : '', 'other');
  });
});

describe('governed checkboxes (ADR 0016, Checkboxes)', () => {
  const boxes = [
    { id: 'review-app', text: 'I have tested the code on the review app' },
    { id: 'screenshots', text: 'I have added screenshots or a video' },
  ];

  test('a checked box is checked and an unchecked one unchecked, matched by exact trimmed text', () => {
    const text = body('## Checklists', '- [x] I have tested the code on the review app  ', '- [ ] I have added screenshots or a video');
    assert.deepEqual(readCheckboxes(text, boxes), [
      { id: 'review-app', state: 'checked' },
      { id: 'screenshots', state: 'unchecked' },
    ]);
  });

  test('a capital X is checked, and *, +, and indented items are list items too', () => {
    assert.deepEqual(readCheckboxes(body('  * [X] I have tested the code on the review app', '+ [ ] I have added screenshots or a video'), boxes), [
      { id: 'review-app', state: 'checked' },
      { id: 'screenshots', state: 'unchecked' },
    ]);
  });

  test('a box whose text differs at all is not found', () => {
    const text = body('- [x] I have tested the code on the review app.', '- [x] i have added screenshots or a video', '[x] I have tested the code on the review app');
    assert.deepEqual(readCheckboxes(text, boxes), [
      { id: 'review-app', state: 'not-found' },
      { id: 'screenshots', state: 'not-found' },
    ]);
  });

  test('a governed box found twice is refused, never one picked', () => {
    const text = body('- [x] I have tested the code on the review app', '- [ ] I have tested the code on the review app');
    assert.deepEqual(readCheckboxes(text, boxes.slice(0, 1)), [{ id: 'review-app', state: 'more-than-once' }]);
  });

  test('a box inside a fenced code block or an HTML comment is not read', () => {
    const text = body('<!-- - [x] I have tested the code on the review app -->', '```', '- [x] I have added screenshots or a video', '```');
    assert.deepEqual(readCheckboxes(text, boxes), [
      { id: 'review-app', state: 'not-found' },
      { id: 'screenshots', state: 'not-found' },
    ]);
  });
});

describe('row texts for the claims text store (ADR 0016, Text and personal data)', () => {
  test("each row of a read table, claim or refused, keyed by the hash of its text, each once", () => {
    const t = read(table('| A | pass | shown | - |', '| B | | shown | - |', '| A | pass | shown | - |'));
    assert.deepEqual(claimRowTexts(t, sha256Hex), [
      { hash: sha256Hex('| A | pass | shown | - |'), text: '| A | pass | shown | - |' },
      { hash: sha256Hex('| B | | shown | - |'), text: '| B | | shown | - |' },
    ]);
  });

  test('a table refused whole, or not found, stores nothing', () => {
    assert.deepEqual(claimRowTexts(read(body('## Claims', header)), sha256Hex), []);
    assert.deepEqual(claimRowTexts(read('no table'), sha256Hex), []);
  });
});
