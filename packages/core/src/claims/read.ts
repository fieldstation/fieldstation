import { evidenceBases, type Claim, type EvidenceBasis } from '../evidence/dimensions.ts';

// What ADR 0016 reads in a governed place: the claims table Pilotbook defines,
// parsed by a fixed grammar and refused when malformed, and the fixed-text
// checkboxes the tenant names. Only these create claims (tiers a and b). The one
// convention here finds links inside a How shown cell the grammar located; they
// count only once resolved against recorded data. Nothing is guessed.

/** The versions of Pilotbook's claims table. The governed file names one. */
export const claimsGrammars = ['claims-table-1'] as const;
export type ClaimsGrammar = (typeof claimsGrammars)[number];

/** A checkbox the tenant names by its exact text, trimmed (ADR 0016, Checkboxes). */
export type GovernedCheckbox = { readonly id: string; readonly text: string };

/** Why a whole table is refused, in the order they're checked. */
export const tableRefusals = ['more-than-one-section', 'no-table', 'more-than-one-table', 'wrong-columns', 'no-separator'] as const;
export type TableRefusal = (typeof tableRefusals)[number];

/** Why one row is refused, in the order they're checked. */
export const rowRefusals = ['cell-count', 'no-outcome', 'unknown-outcome', 'empty-claim'] as const;
export type RowRefusal = (typeof rowRefusals)[number];

/** A declared basis: an evidence basis as written, or `other`. Never free text. */
export type DeclaredBasis = EvidenceBasis | 'other';

/**
 * A row of the table, by its position (the row number, from 1) and its text: the line as
 * read, trimmed. The text goes only to the claims text store, never the ledger.
 */
export type TableRow =
  | {
      readonly kind: 'claim';
      readonly position: number;
      readonly text: string;
      readonly value: Claim;
      readonly claim: string;
      readonly howShown: string;
      /** The http and https links in How shown, in order, each once. */
      readonly urls: readonly string[];
      /** See declaredRevision. */
      readonly revision: string;
      /** Null when the table has no Basis column. */
      readonly basis: DeclaredBasis | null;
    }
  | { readonly kind: 'refused'; readonly position: number; readonly text: string; readonly reason: RowRefusal };

/** No `## Claims` heading is `not-found`, which says nothing was claimed there, and isn't a refusal. */
export type TableRead = { readonly kind: 'not-found' } | { readonly kind: 'refused'; readonly reason: TableRefusal } | { readonly kind: 'read'; readonly rows: readonly TableRow[] };

export type CheckboxState = 'checked' | 'unchecked' | 'not-found' | 'more-than-once';
export type CheckboxRead = { readonly id: string; readonly state: CheckboxState };

const columns = ['claim', 'outcome', 'how shown', 'revision'];
const outcomes: { readonly [outcome: string]: Claim } = { pass: 'reported-pass', fail: 'reported-failure', 'not assessed': 'blocked-or-not-assessed' };

/** Reads the claims table in a governed place's text (ADR 0016, The claims table). */
export function readClaimsTable(text: string, grammar: ClaimsGrammar): TableRead {
  switch (grammar) {
    case 'claims-table-1':
      return readTable1(visibleLines(text));
  }
}

function readTable1(lines: readonly string[]): TableRead {
  const isHeading = (line: string) => /^#{1,2}(\s|$)/.test(line.trim());
  const starts = lines.flatMap((line, i) => (/^##[ \t]+claims[ \t]*$/i.test(line.trim()) ? [i] : []));
  if (starts.length === 0) return { kind: 'not-found' };
  if (starts.length > 1) return { kind: 'refused', reason: 'more-than-one-section' };

  const rest = lines.slice(starts[0]! + 1);
  const end = rest.findIndex(isHeading);
  const section = end === -1 ? rest : rest.slice(0, end);

  // A table is a run of lines starting with `|`. One run only: never pick between two.
  const isRow = (line: string) => line.trim().startsWith('|');
  const first = section.findIndex(isRow);
  if (first === -1) return { kind: 'refused', reason: 'no-table' };
  const after = section.slice(first);
  const runEnd = after.findIndex((line) => !isRow(line));
  const run = runEnd === -1 ? after : after.slice(0, runEnd);
  if (runEnd !== -1 && after.slice(runEnd).some(isRow)) return { kind: 'refused', reason: 'more-than-one-table' };

  const [header = '', separator, ...rows] = run.map((line) => line.trim());
  const headings = cells(header).map((cell) => cell.toLowerCase());
  const withBasis = headings.length === columns.length + 1 && headings[columns.length] === 'basis';
  if (headings.slice(0, columns.length).join('|') !== columns.join('|') || (headings.length !== columns.length && !withBasis)) {
    return { kind: 'refused', reason: 'wrong-columns' };
  }
  // Without this, a claim in the separator's place would be read as one.
  const delimiters = separator === undefined ? [] : cells(separator);
  if (delimiters.length !== headings.length || !delimiters.every((cell) => /^:?-+:?$/.test(cell))) return { kind: 'refused', reason: 'no-separator' };

  return { kind: 'read', rows: rows.map((line, i) => readRow(line, i + 1, headings.length, withBasis)) };
}

function readRow(text: string, position: number, width: number, withBasis: boolean): TableRow {
  const refused = (reason: RowRefusal): TableRow => ({ kind: 'refused', position, text, reason });
  const row = cells(text);
  if (row.length !== width) return refused('cell-count');
  const [claim = '', rawOutcome = '', howShown = '', revision = '', basis = ''] = row;
  const outcome = plain(rawOutcome).toLowerCase();
  if (outcome === '') return refused('no-outcome');
  const value = outcomes[outcome];
  if (value === undefined) return refused('unknown-outcome');
  if (plain(claim) === '') return refused('empty-claim');
  return { kind: 'claim', position, text, value, claim, howShown, urls: linksIn(howShown), revision: declaredRevision(revision), basis: withBasis ? declaredBasis(basis) : null };
}

/** A declared basis: one of ADR 0004's evidence bases, in or out of a code span, else `other`. */
export function declaredBasis(cell: string): DeclaredBasis {
  const value = plain(cell);
  return (evidenceBases as readonly string[]).includes(value) ? (value as EvidenceBasis) : 'other';
}

/**
 * A declared revision: 7 to 40 hex digits, lowercased, or `uncommitted`, `unknown`, or `-`
 * as written, else `other`. A recognized form only, so no free text reaches the ledger.
 */
export function declaredRevision(cell: string): string {
  const value = plain(cell);
  if (/^[0-9a-f]{7,40}$/i.test(value)) return value.toLowerCase();
  return value === 'uncommitted' || value === 'unknown' || value === '-' ? value : 'other';
}

/** Reads each governed checkbox in a place's text: a `- [ ]` or `- [x]` list item whose text, trimmed, is exactly the governed text. */
export function readCheckboxes(text: string, checkboxes: readonly GovernedCheckbox[]): readonly CheckboxRead[] {
  const items = visibleLines(text).flatMap((line) => {
    const m = /^\s*[-*+]\s+\[([ xX])\]\s+(.*)$/.exec(line);
    return m === null ? [] : [{ checked: m[1] !== ' ', text: m[2]!.trim() }];
  });
  return checkboxes.map(({ id, text: governed }) => {
    const found = items.filter((item) => item.text === governed);
    const state: CheckboxState = found.length === 0 ? 'not-found' : found.length > 1 ? 'more-than-once' : found[0]!.checked ? 'checked' : 'unchecked';
    return { id, state };
  });
}

/**
 * Each row of a read table, claim or refused, with its text and the hash the ledger records
 * of it: what the claims text store holds (ADR 0016, Text and personal data). Each text once.
 */
export function claimRowTexts(table: TableRead, sha256Hex: (text: string) => string): readonly { readonly hash: string; readonly text: string }[] {
  if (table.kind !== 'read') return [];
  const texts = [...new Set(table.rows.map((row) => row.text))];
  return texts.map((text) => ({ hash: sha256Hex(text), text }));
}

/**
 * The lines as they'd render: CRLF read as LF, HTML comments removed (an unclosed one hides
 * the rest), and fenced code blocks blanked, so a quoted example or commented guidance is never read.
 */
function visibleLines(text: string): readonly string[] {
  const out: string[] = [];
  let fence: { readonly char: string; readonly length: number } | null = null;
  let inComment = false;
  for (const raw of text.replaceAll('\r\n', '\n').split('\n')) {
    let line = raw;
    if (fence !== null) {
      const close = /^ {0,3}(`{3,}|~{3,})\s*$/.exec(line);
      if (close !== null && close[1]![0] === fence.char && close[1]!.length >= fence.length) fence = null;
      out.push('');
      continue;
    }
    if (inComment) {
      const close = line.indexOf('-->');
      if (close === -1) {
        out.push('');
        continue;
      }
      line = line.slice(close + 3);
      inComment = false;
    }
    for (let open = line.indexOf('<!--'); open !== -1; open = line.indexOf('<!--')) {
      const close = line.indexOf('-->', open + 4);
      if (close === -1) {
        line = line.slice(0, open);
        inComment = true;
        break;
      }
      line = line.slice(0, open) + line.slice(close + 3);
    }
    const open = /^ {0,3}(`{3,}|~{3,})/.exec(line);
    if (open !== null) {
      fence = { char: open[1]![0]!, length: open[1]!.length };
      out.push('');
      continue;
    }
    out.push(line);
  }
  return out;
}

/** Splits a table row on unescaped pipes and trims each cell. */
function cells(row: string): string[] {
  return row
    .trim()
    .replace(/^\|/, '')
    .replace(/(?<!\\)\|$/, '')
    .split(/(?<!\\)\|/)
    .map((cell) => cell.trim());
}

/** Drops a surrounding code span, so `none` and none read the same. */
function plain(cell: string): string {
  return cell.replace(/^`(.*)`$/, '$1').trim();
}

/** The http and https links in a cell, in order, each once, without trailing punctuation. */
function linksIn(cell: string): readonly string[] {
  const found = [...cell.matchAll(/https?:\/\/[^\s<>()[\]`|]+/g)].map((m) => m[0].replace(/[.,;:!?]+$/, ''));
  return [...new Set(found)];
}
