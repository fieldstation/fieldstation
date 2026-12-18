import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import { summaryLabel } from '../src/evidence/summary-label.ts';
import type { EvidenceItem } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import { deriveClaimDimensions, type ClaimDimensions, type SnapshotItemEntry } from '../src/ledger/derive.ts';
import type { TypedEntry } from '../src/ledger/entries.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { A, BASE, evidence, gh, mutable, workedInput } from './input-builder.ts';

// A claim's assessment (ADR 0016, The claim assessment, and its 2026-10-20
// amendments): five of the six dimensions, with no authority, since no obligation
// gives a claim one. The claim follows 0007's order over the claim and the current
// evidence its links resolved to, so a failure wins. Basis, provenance, and
// revision come only from that evidence, the one item 0007's order picks first.
// Sufficiency is unknown: no one judges a claim yet. The label is 0004's mapping.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const OTHER = 'f00d'.repeat(10);

const box = { id: 'review-app', text: 'I have tested the code on the review app' };
const table = (...rows: string[]) => ['## Claims', '| Claim | Outcome | How shown | Revision |', '|---|---|---|---|', ...rows].join('\n');
const link = (id: string) => `[run](https://github.com/acme/pay/runs/${id})`;
type Outcome = EvidenceItem['outcome'];

/** A ledger whose first run records `found` and then reads `body`, and the first claim's dimensions at commit A. */
function assess(body: string, found: unknown[] = []): { dims: ClaimDimensions; claim: TypedEntry<'claim'>; ledger: Ledger } {
  const input = mutable(workedInput());
  input.tenant.governed.claims = { places: ['pr-body'], checkboxes: [box], grammar: 'claims-table-1' };
  input.steps[0].found.splice(4, 0, { type: 'commit', sha: OTHER, tree: '7ee1'.repeat(10), parents: [BASE], at: gh('09:39:00') }, ...found);
  input.steps[0].places = [{ place: 'pr-body', text: body }];
  const ledger = buildLedger(input, deps);
  const all = typed(ledger);
  const claim = all.find((e): e is TypedEntry<'claim'> => e.kind === 'claim' && e.statement !== null)!;
  const items = all.filter((e): e is SnapshotItemEntry => ['authorization', 'claim', 'evidence', 'link', 'sufficiency', 'risk-accepted', 'correction'].includes(e.kind));
  const revision = all.find((e): e is TypedEntry<'revision'> => e.kind === 'revision' && e.sha === A)!;
  return { dims: deriveClaimDimensions({ claim, items, revision }), claim, ledger };
}
const ev = (id: string, outcome: Outcome = 'success', sha = A) => ({ ...evidence(id, sha, gh('09:45:00')), outcome });
const values = (d: ClaimDimensions) => ({ claim: d.claim.value, basis: d.basis.value, provenance: d.provenance.value, revision: d.revision.value, sufficiency: d.sufficiency.value });
const label = (d: ClaimDimensions) => summaryLabel(values(d));

describe('the claim assessment (ADR 0016)', () => {
  test('it has five dimensions and no authority', () => {
    assert.deepEqual(Object.keys(assess(table(`| CI | pass | ${link('ev-x')} | - |`), [ev('ev-x')]).dims).sort(), ['basis', 'claim', 'provenance', 'revision', 'sufficiency']);
  });

  test("ADR 0016's examples: CI passing on the assessed commit reads inferred, a checked attestation unknown, an unchecked one missing", () => {
    const ci = assess(table(`| CI passes | pass | ${link('ev-x')} | ${A.slice(0, 7)} |`), [ev('ev-x')]).dims;
    assert.deepEqual(values(ci), { claim: 'reported-pass', basis: 'artifact-with-claim', provenance: 'established', revision: 'match-established', sufficiency: 'unknown' });
    assert.equal(label(ci), 'inferred');
    const checked = assess(`- [x] ${box.text}`).dims;
    assert.deepEqual(values(checked), { claim: 'reported-pass', basis: 'assertion-only', provenance: 'unknown', revision: 'unknown', sufficiency: 'unknown' });
    assert.equal(label(checked), 'unknown');
    const unchecked = assess(`- [ ] ${box.text}`).dims;
    assert.deepEqual(values(unchecked), { claim: 'unaddressed', basis: 'none', provenance: 'unknown', revision: 'unknown', sufficiency: 'unknown' });
    assert.equal(label(unchecked), 'missing');
  });

  test('with no resolved evidence, basis is assertion-only, and provenance and revision unknown, whatever the claim declares', () => {
    const { dims } = assess(table(`| CI | pass | https://ci.example/1 | ${A} |`));
    assert.deepEqual(values(dims), { claim: 'reported-pass', basis: 'assertion-only', provenance: 'unknown', revision: 'unknown', sufficiency: 'unknown' });
    assert.deepEqual(dims.basis.support.map((r) => r.seq), [assess(table(`| CI | pass | https://ci.example/1 | ${A} |`)).claim.seq]);
  });

  test('basis, provenance, and revision come from the evidence the links resolved to, never the declared revision', () => {
    // The row declares commit A; the evidence ran on another commit, so it is stale at A.
    const { dims } = assess(table(`| CI | pass | ${link('ev-x')} | ${A} |`), [ev('ev-x', 'success', OTHER)]);
    assert.equal(dims.revision.value, 'mismatch-established');
    assert.equal(label(dims), 'stale');
    // An uploader's artifact: claimed provenance, revision unknown.
    const artifact = { ...ev('ev-y'), kind: 'artifact', run: { source: 'none' }, producer: { identifiedBy: 'uploader', name: 'someone', runner: 'unknown' } };
    const up = assess(table(`| Screens | pass | ${link('ev-y')} | - |`), [artifact]).dims;
    assert.deepEqual([up.provenance.value, up.revision.value], ['claimed', 'unknown']);
  });

  test('with several resolved items, the set is the one 0007 picks first: by revision, then provenance, then basis, then the earliest', () => {
    const { dims, ledger } = assess(table(`| CI | pass | ${link('ev-old')} ${link('ev-new')} | - |`), [ev('ev-old', 'success', OTHER), ev('ev-new')]);
    const evNew = typed(ledger).find((e) => e.kind === 'evidence' && e.id === 'ev-new')!;
    assert.equal(dims.revision.value, 'match-established');
    assert.ok(dims.basis.support.some((r) => r.seq === evNew.seq));
    assert.equal(dims.basis.support.length, 1);
  });

  test('retracted evidence no longer counts', () => {
    const { claim, ledger } = assess(table(`| CI | pass | ${link('ev-x')} | - |`), [ev('ev-x')]);
    const items = typed(ledger).filter((e): e is SnapshotItemEntry => e.kind === 'evidence' || e.kind === 'claim');
    const evidenceEntry = items.find((e) => e.id === 'ev-x')!;
    const retraction = { ...evidenceEntry, kind: 'correction', id: 'co-1', corrects: { id: 'ev-x', ref: { seq: evidenceEntry.seq, hash: evidenceEntry.hash } }, seq: 999 } as unknown as SnapshotItemEntry;
    const revision = typed(ledger).find((e): e is TypedEntry<'revision'> => e.kind === 'revision' && e.sha === A)!;
    assert.equal(deriveClaimDimensions({ claim, items: [...items, retraction], revision }).basis.value, 'assertion-only');
  });

  test('sufficiency is unknown: no one has judged the claim', () => {
    assert.deepEqual(assess(table(`| CI | pass | ${link('ev-x')} | - |`), [ev('ev-x')]).dims.sufficiency, { value: 'unknown', support: [] });
  });
});

describe("the claim dimension follows 0007's order over the claim and its current evidence (ADR 0016, 2026-10-20 amendment)", () => {
  const claimOf = (outcome: string, ...found: ReturnType<typeof ev>[]) => assess(table(`| X | ${outcome} | ${found.map((f) => link(f.id)).join(' ')} | - |`), found).dims.claim.value;

  test('a claim of pass whose evidence failed reads reported-failure: a failure wins', () => {
    assert.equal(claimOf('pass', ev('ev-x', 'failure')), 'reported-failure');
  });

  test('a claim of fail whose evidence passed reads reported-failure', () => {
    assert.equal(claimOf('fail', ev('ev-x', 'success')), 'reported-failure');
  });

  test('evidence that failed comes before a claim of not assessed', () => {
    assert.equal(claimOf('not assessed', ev('ev-x', 'failure')), 'reported-failure');
  });

  test('a claim of not assessed comes before evidence that passed', () => {
    assert.equal(claimOf('not assessed', ev('ev-x', 'success')), 'blocked-or-not-assessed');
  });

  test("a claim of pass comes before evidence whose outcome is other", () => {
    assert.equal(claimOf('pass', ev('ev-x', 'other')), 'reported-pass');
  });

  test('a failure on another commit is not current while evidence on the assessed commit is', () => {
    assert.equal(claimOf('pass', ev('ev-x', 'failure', OTHER), ev('ev-y', 'success')), 'reported-pass');
    // With only stale evidence, every item is current, and its failure wins.
    assert.equal(claimOf('pass', ev('ev-x', 'failure', OTHER)), 'reported-failure');
  });

  test("its support cites the claim and the evidence that report the value", () => {
    const { dims, claim, ledger } = assess(table(`| X | pass | ${link('ev-x')} | - |`), [ev('ev-x', 'failure')]);
    const evidenceEntry = typed(ledger).find((e) => e.kind === 'evidence' && e.id === 'ev-x')!;
    assert.deepEqual(dims.claim.support.map((r) => r.seq), [evidenceEntry.seq]);
    const passing = assess(table(`| X | pass | ${link('ev-x')} | - |`), [ev('ev-x', 'success')]);
    assert.deepEqual(passing.dims.claim.support.map((r) => r.seq).sort(), [passing.claim.seq, typed(passing.ledger).find((e) => e.kind === 'evidence' && e.id === 'ev-x')!.seq].sort());
    assert.ok(claim.seq > 0);
  });
});
