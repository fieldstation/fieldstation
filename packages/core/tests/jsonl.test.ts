import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import { canonicalize } from '../src/ledger/jcs.ts';
import { bodyFields, readLedger, serializeLedger, type LedgerErrorKind } from '../src/ledger/jsonl.ts';
import { entryKinds } from '../src/ledger/ledger.ts';
import { A, changedPaths, gh, linkedEvidence, mutable, workedInput } from './input-builder.ts';

// The ledger file (ADR 0003, Files and Tamper evidence): one canonical JSON entry
// per line. Reading returns the entries and explicit per-line errors. Each case
// ADR 0003 lists as detected has a test here, and each case it lists as not
// detected is pinned, so closing a gap (or opening one) changes a test.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const text = (input: CollectedInput = workedInput()) => serializeLedger(buildLedger(input, deps));
const read = (t: string) => readLedger(t, { sha256Hex });
const linesOf = (t: string) => t.split('\n').slice(0, -1);
const join = (lines: readonly string[]) => `${lines.join('\n')}\n`;

/**
 * Re-hashes and re-chains entries from `from` on, as someone who controls storage
 * could, and updates every reference to a re-hashed entry.
 */
function rewrite(lines: string[], from: number): string[] {
  const out = [...lines];
  const renamed = new Map<string, string>();
  const remap = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(remap);
    if (typeof v !== 'object' || v === null) return v;
    const o = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, remap(x)]));
    if (typeof o.seq === 'number' && typeof o.hash === 'string' && Object.keys(o).length === 2) o.hash = renamed.get(o.hash) ?? o.hash;
    return o;
  };
  for (let i = from; i < out.length; i++) {
    const { hash: old, ...rest } = JSON.parse(out[i]!) as Record<string, unknown>;
    const entry = remap(rest) as Record<string, unknown>;
    if (i > 0) entry.prev = (JSON.parse(out[i - 1]!) as { hash: string }).hash;
    const hash = sha256Hex(canonicalize(entry));
    renamed.set(old as string, hash);
    out[i] = canonicalize({ ...entry, hash });
  }
  return out;
}
const edit = (line: string, change: (e: any) => void) => {
  const e = JSON.parse(line);
  change(e);
  return canonicalize(e);
};
const kinds = (t: string) => read(t).errors.map((e) => [e.line, e.kind] as [number, LedgerErrorKind]);
/**
 * The errors start with `head`, and any after it are later entries whose support
 * cites the broken or missing entry: they can't be trusted either, and say so.
 */
function startsWith(t: string, head: [number, LedgerErrorKind][]): void {
  const errors = kinds(t);
  assert.deepEqual(errors.slice(0, head.length), head);
  const last = head.at(-1)![0];
  for (const [line, kind] of errors.slice(head.length)) assert.ok(line > last && kind === 'missing-support', `unexpected ${kind} on line ${line}`);
}

describe('round trip', () => {
  const variants: [string, CollectedInput][] = [['worked example', workedInput()]];
  const unmerged = mutable(workedInput());
  unmerged.steps.pop();
  variants.push(['an open PR', unmerged]);
  const unicode = mutable(workedInput());
  unicode.steps[0].found[6].text = 'Rückerstattung über dem Limit: 😀 "quoted" \\ and a\nnewline';
  variants.push(['non-ASCII text, quotes, and newlines', unicode]);

  for (const [name, input] of variants) {
    test(`${name}: serialize then read gives the same entries and no errors`, () => {
      const ledger = buildLedger(input, deps);
      const t = serializeLedger(ledger);
      assert.ok(t.endsWith('\n'));
      assert.equal(linesOf(t).length, ledger.entries.length);
      linesOf(t).forEach((line, i) => assert.equal(line, canonicalize(ledger.entries[i])));
      assert.deepEqual(read(t), { entries: ledger.entries, errors: [] });
    });
  }

  test('an empty file reads as no entries and no errors', () => {
    assert.deepEqual(read(''), { entries: [], errors: [] });
  });

  test("every written entry has exactly its kind's fields, as docs/ledger-format.md lists them", () => {
    const input = mutable(workedInput());
    input.tenant.governed.authorizationRules = [{ id: 'rule-1', via: 'jira-transition:Approved', role: null }];
    input.tenant.governed.policies = [{ id: 'migrations', version: 'v1', selector: { paths: ['db/**'] }, text: 'A database owner reviews it.' }];
    // ADR 0016: a governed place read, for a claims-read entry and a claim derived from it.
    input.tenant.governed.claims = { places: ['pr-body'], checkboxes: [], grammar: 'claims-table-1' };
    input.steps[0].places = [{ place: 'pr-body', text: '## Claims\n| Claim | Outcome | How shown | Revision |\n|---|---|---|---|\n| A | pass | x | - |' }];
    input.steps[0].found.splice(4, 0, changedPaths('cp-1', A, { paths: [{ path: 'db/0001.sql', previous: null }] }));
    input.steps[0].found.splice(8, 0, { type: 'authorization', id: 'au-1', obligation: 'ob-1', actor: 'act-7', via: 'jira-transition:Approved', contentHash: '5e5e'.repeat(16), at: gh('08:30:00') });
    input.steps.splice(2, 0, {
      kind: 'operator',
      id: 'op-1',
      at: '2026-10-12T10:35:00Z',
      runBy: 'person',
      found: [
        { type: 'sufficiency', id: 'su-1', obligation: 'ob-1', actor: 'act-7', value: 'needs-review', scope: 's', revision: A, reason: 'r', evidence: [], coversWholeCriterion: false, at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' } },
        { type: 'risk-accepted', id: 'rk-1', obligation: 'ob-1', actor: 'act-7', scope: 's', reason: 'r', at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' } },
        { type: 'correction', id: 'co-1', corrects: 'ev-2', action: 'retract', actor: 'act-7', reason: 'r', at: { basis: 'pilotbook-recorded', time: '2026-10-12T10:35:00Z' } },
      ],
    });
    const seen = new Set<string>();
    for (const e of buildLedger(input, deps).entries) {
      seen.add(e.kind);
      const envelope = ['v', 'seq', 'prev', 'hash', 'tenant', 'mode', 'kind', 'recordedAt', 'recordedBy'];
      // ADR 0011, 2026-10-20 amendment: an operator step's items, other than its actor, carry runBy too.
      const declared = 'foundIn' in e && (e.foundIn as { step: string }).step === 'operator' && e.kind !== 'actor' ? ['runBy'] : [];
      assert.deepEqual(Object.keys(e).sort(), [...envelope, ...bodyFields[e.kind], ...declared].sort(), e.kind);
    }
    assert.deepEqual([...seen].sort(), [...entryKinds].sort());
  });
});

describe('detected (ADR 0003, Tamper evidence)', () => {
  const lines = linesOf(text());
  const evidenceLine = lines.findIndex((l) => l.includes('"kind":"evidence"'));

  test('an edited entry: its hash no longer matches', () => {
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { e.outcome = 'failure'; });
    startsWith(join(t), [[evidenceLine + 1, 'hash-mismatch']]);
    assert.ok(!read(join(t)).entries.some((e) => e.seq === evidenceLine));
  });

  test('an edited entry with its hash recomputed: the next entry no longer chains to it', () => {
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { e.outcome = 'failure'; });
    t.splice(evidenceLine, 1, ...rewrite(t, evidenceLine).slice(evidenceLine, evidenceLine + 1));
    startsWith(join(t), [[evidenceLine + 2, 'broken-chain']]);
  });

  test('an interior entry removed', () => {
    const t = [...lines];
    t.splice(evidenceLine, 1);
    startsWith(join(t), [[evidenceLine + 1, 'broken-chain']]);
  });

  test('an entry inserted', () => {
    const t = [...lines];
    t.splice(evidenceLine, 0, lines[evidenceLine + 1]!);
    assert.ok(kinds(join(t)).some(([line, kind]) => line === evidenceLine + 1 && kind === 'broken-chain'));
  });

  test('entries reordered', () => {
    const t = [...lines];
    [t[evidenceLine], t[evidenceLine + 1]] = [t[evidenceLine + 1]!, t[evidenceLine]!];
    assert.ok(kinds(join(t)).some(([, kind]) => kind === 'broken-chain'));
  });

  test('an entry copied from another ledger', () => {
    const other = mutable(workedInput());
    other.change.number = 43;
    const otherLines = linesOf(text(other));
    const t = [...lines];
    t[evidenceLine] = otherLines[evidenceLine]!;
    // It doesn't chain to the entry before it, and the entry after it doesn't chain to it.
    startsWith(join(t), [[evidenceLine + 1, 'broken-chain'], [evidenceLine + 2, 'broken-chain']]);
  });

  test('a partially written last line', () => {
    const t = join(lines);
    assert.deepEqual(kinds(t.slice(0, t.length - 20)), [[lines.length, 'partial-line']]);
  });

  test('a damaged interior line', () => {
    const t = [...lines];
    t[evidenceLine] = t[evidenceLine]!.slice(0, 40);
    startsWith(join(t), [[evidenceLine + 1, 'invalid-json'], [evidenceLine + 2, 'broken-chain']]);
  });

  test('an unknown kind is reported, never skipped silently', () => {
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { e.kind = 'telemetry'; });
    assert.ok(kinds(join(rewrite(t, evidenceLine))).some(([line, kind]) => line === evidenceLine + 1 && kind === 'unknown-kind'));
  });

  test('a newer version makes the ledger unreadable from that entry on', () => {
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { e.v = 2; });
    const result = read(join(rewrite(t, evidenceLine)));
    assert.deepEqual(result.errors.map((e) => [e.line, e.kind]), [[evidenceLine + 1, 'unsupported-version']]);
    assert.equal(result.entries.length, evidenceLine);
  });

  test('a missing field', () => {
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { delete e.run; });
    assert.ok(kinds(join(rewrite(t, evidenceLine))).some(([line, kind]) => line === evidenceLine + 1 && kind === 'missing-field'));
  });

  test('an unexpected field', () => {
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { e.verified = true; });
    assert.ok(kinds(join(rewrite(t, evidenceLine))).some(([line, kind]) => line === evidenceLine + 1 && kind === 'unexpected-field'));
  });

  test('a value without its support is reported, not upgraded or downgraded', () => {
    const t = [...lines];
    const at = t.findIndex((l) => l.includes('"kind":"assessment"') && l.includes('"established"'));
    t[at] = edit(t[at]!, (e) => { e.dimensions.provenance.support = []; });
    const result = read(join(rewrite(t, at)));
    assert.deepEqual([...new Set(result.errors.map((e) => `${e.line} ${e.kind}`))], [`${at + 1} missing-support`]);
    assert.ok(result.errors.some((e) => /provenance: established needs evidence/.test(e.message)));
  });

  test("a ranOn that doesn't follow its run, chain recomputed: the revision it supports is missing-support (ADR 0007)", () => {
    // A pull_request run whose ranOn still says it ran on the head: the head match can't rest on it.
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { e.run.event = 'pull_request'; });
    const result = read(join(rewrite(t, evidenceLine)));
    assert.ok(result.errors.length > 0 && result.errors.every((e) => e.kind === 'missing-support' && e.line > evidenceLine + 1), JSON.stringify(result.errors));
    assert.ok(result.errors.some((e) => /revision: match-established needs evidence whose platform-reported commit is/.test(e.message)));
  });

  test('support that cites a later entry', () => {
    const t = [...lines];
    const at = t.findIndex((l) => l.includes('"kind":"assessment"') && l.includes('"established"'));
    const later = JSON.parse(t.at(-1)!) as { seq: number; hash: string };
    t[at] = edit(t[at]!, (e) => { e.dimensions.claim.support = [{ seq: later.seq, hash: later.hash }]; });
    assert.ok(kinds(join(rewrite(t, at))).some(([line, kind]) => line === at + 1 && kind === 'missing-support'));
  });

  test('a line that is valid but not canonical: reported, and its hash still checks', () => {
    const t = [...lines];
    t[evidenceLine] = JSON.stringify(JSON.parse(t[evidenceLine]!), null, 0).replace('{"', '{ "');
    assert.deepEqual(kinds(join(t)), [[evidenceLine + 1, 'not-canonical']]);
  });

  test('a tenant that differs from the opened entry', () => {
    const t = [...lines];
    t[evidenceLine] = edit(t[evidenceLine]!, (e) => { e.tenant = 't2'; });
    assert.ok(kinds(join(rewrite(t, evidenceLine))).some(([line, kind]) => line === evidenceLine + 1 && kind === 'inconsistent'));
  });

  test('a ledger that does not start with opened', () => {
    assert.ok(kinds(join(rewrite(lines.slice(1).map((l, i) => edit(l, (e) => { e.seq = i; })), 0))).some(([line, kind]) => line === 1 && kind === 'inconsistent'));
  });
});

describe('not detected (ADR 0003, Tamper evidence), pinned until external anchoring (M2)', () => {
  const lines = linesOf(text());

  test('a truncated tail reads as a shorter, clean ledger', () => {
    assert.deepEqual(read(join(lines.slice(0, -2))).errors, []);
  });

  test('a full rewrite with recomputed hashes by whoever controls storage reads clean', () => {
    const t = [...lines];
    const at = t.findIndex((l) => l.includes('"kind":"claim"'));
    t[at] = edit(t[at]!, (e) => { e.where = 'a different place'; });
    assert.deepEqual(read(join(rewrite(t, at))).errors, []);
  });

  test('evidence Pilotbook saw but never recorded leaves no trace', () => {
    const fewer = mutable(workedInput());
    fewer.steps[1].found = [...linkedEvidence('ev-1', A, gh('09:50:00'))];
    assert.deepEqual(read(text(fewer)).errors, []);
  });
});
