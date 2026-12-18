import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput, SourceTime } from '../src/input/collected.ts';
import { validateCollectedInput } from '../src/input/validate.ts';
import { appendToLedger } from '../src/ledger/append.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { TypedEntry } from '../src/ledger/entries.ts';
import { readLedger, serializeLedger } from '../src/ledger/jsonl.ts';
import type { Ledger } from '../src/ledger/ledger.ts';
import { timing } from '../src/ledger/timing.ts';
import { A, BASE, evidence, gh, mutable, workedInput } from './input-builder.ts';

// How the ledger records the claims ADR 0016 reads in a governed place. Core
// derives them from the place's text, as it derives a policy's matches: each run
// records what it sees, an unchanged claim is the same item, a changed or removed
// one is retracted by a correction no one made, links and SHAs resolve against
// what is recorded when the claim is, and a claim existed no later than the run
// that saw it (the `pilotbook-seen` basis), never after an approval it may predate.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const build = (input: CollectedInput) => buildLedger(input, deps);
const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const ofKind = <K extends TypedEntry['kind']>(ledger: Ledger, kind: K) => typed(ledger).filter((e): e is TypedEntry<K> => e.kind === kind);
const derivedClaims = (ledger: Ledger) => ofKind(ledger, 'claim').filter((e) => e.statement !== null);
const problems = (input: unknown) => {
  const r = validateCollectedInput(input);
  return r.ok ? [] : r.problems;
};

const box = { id: 'review-app', text: 'I have tested the code on the review app' };
const governedClaims = { places: ['pr-body'], checkboxes: [box], grammar: 'claims-table-1' };
const header = ['## Claims', '| Claim | Outcome | How shown | Revision |', '|---|---|---|---|'];
const prBody = (rows: readonly string[], boxes: readonly string[] = []) => [...header, ...rows, '', '## Checklists', ...boxes].join('\n');
const ROW_CI = `| CI passes | pass | [run](https://github.com/acme/pay/runs/ev-9) | ${A.slice(0, 7)} |`;
const ROW_DOCS = '| Docs build | not assessed | nothing yet | - |';
const CHECKED = `- [x] ${box.text}`;
const UNCHECKED = `- [ ] ${box.text}`;
const seenAt = (end: string): SourceTime => ({ basis: 'pilotbook-seen', time: end });

/** The worked input, with a governed claims section, and the first run reading `body` in the PR body. */
function claimsInput(body: string): any {
  const input = mutable(workedInput());
  input.tenant.governed.claims = governedClaims;
  input.steps[0].places = [{ place: 'pr-body', text: body }];
  return input;
}

/** A run after the worked input's runs that reads `body` and finds `found`. */
function laterRun(id: string, end: string, body: string | null, found: unknown[] = []) {
  return { kind: 'collection', id, start: end, end, head: A, found, unreached: [], ...(body === null ? {} : { places: [{ place: 'pr-body', text: body }] }) };
}

describe('the governed claims section (ADR 0016)', () => {
  test('a ledger whose governed inputs have no claims section pins no claims hash, so existing ledgers read the same', () => {
    const [governance] = ofKind(build(workedInput()), 'governance');
    assert.equal('claims' in governance!.sections, false);
  });

  test('a claims section is pinned by its hash, like every governed input (ADR 0006)', () => {
    const [governance] = ofKind(build(claimsInput(prBody([]))), 'governance');
    assert.equal((governance!.sections as Record<string, string>).claims, sha256Hex(JSON.stringify({ checkboxes: [box], grammar: 'claims-table-1', places: ['pr-body'] })));
  });

  test('a malformed claims section is refused', () => {
    const bad = (claims: unknown) => {
      const input = claimsInput(prBody([]));
      input.tenant.governed.claims = claims;
      return problems(input);
    };
    assert.deepEqual(bad(governedClaims), []);
    assert.match(bad({ ...governedClaims, places: ['jira-qa'] }).join('\n'), /places\[0\]/);
    assert.match(bad({ ...governedClaims, places: ['pr-body', 'pr-body'] }).join('\n'), /twice/);
    assert.match(bad({ ...governedClaims, grammar: 'claims-table-2' }).join('\n'), /grammar/);
    assert.match(bad({ ...governedClaims, checkboxes: [box, { id: 'review-app', text: 'other' }] }).join('\n'), /duplicate checkbox review-app/);
    assert.match(bad({ ...governedClaims, checkboxes: [box, { id: 'other', text: box.text }] }).join('\n'), /same text/);
    assert.match(bad({ ...governedClaims, checkboxes: [{ id: 'x', text: ' padded ' }] }).join('\n'), /trimmed/);
    assert.match(bad({ ...governedClaims, checkboxes: [{ id: 'x y', text: 'ok' }] }).join('\n'), /letters, digits/);
    assert.match(bad({ ...governedClaims, extra: 1 }).join('\n'), /unexpected field/);
  });

  test('a run reads only a place the claims section in force names', () => {
    const ungoverned = claimsInput(prBody([ROW_CI]));
    delete ungoverned.tenant.governed.claims;
    assert.match(problems(ungoverned).join('\n'), /steps\[0\]\.places\[0\]\.place: pr-body isn't a place the governed claims section names/);
    const twice = claimsInput(prBody([]));
    twice.steps[0].places.push({ place: 'pr-body', text: '' });
    assert.match(problems(twice).join('\n'), /read twice/);
    const operator = claimsInput(prBody([]));
    operator.steps.push({ kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T11:00:00Z', found: [], places: [] });
    assert.match(problems(operator).join('\n'), /steps\[3\]\.places: unexpected field/);
  });

  test('IDs with the claim: prefix and pilotbook-seen times are core\'s to derive, never collected', () => {
    const prefixed = claimsInput(prBody([]));
    prefixed.steps[0].found.push({ type: 'claim', id: 'claim:pr-body:1', obligation: null, actor: 'act-7', value: 'reported-pass', where: 'pr-body', at: gh('09:41:00') });
    assert.match(problems(prefixed).join('\n'), /claim: is the prefix of IDs core derives/);
    const seen = claimsInput(prBody([]));
    seen.steps[0].found.find((i: { id?: string }) => i.id === 'cl-1').at = seenAt('2026-10-12T09:41:00Z');
    assert.match(problems(seen).join('\n'), /pilotbook-seen/);
  });
});

describe('recording claims from a governed place (ADR 0016)', () => {
  test('a table row is a claim with no obligation and no actor, its statement a hash and position, seen by the run', () => {
    const input = claimsInput(prBody([ROW_DOCS]));
    const [claim] = derivedClaims(build(input));
    const { v: _v, seq: _s, prev: _p, hash: _h, tenant: _t, mode: _m, kind: _k, recordedAt: _r, recordedBy: _b, ...body } = claim!;
    assert.deepEqual(body, {
      id: 'claim:pr-body:1',
      obligation: null,
      actor: null,
      value: 'blocked-or-not-assessed',
      where: 'pr-body',
      statement: { kind: 'table-row', grammar: 'claims-table-1', position: 1, hash: sha256Hex(ROW_DOCS) },
      declared: { basis: null, revision: '-' },
      pointers: { evidence: [], unresolved: 0 },
      revision: 'unknown',
      at: seenAt('2026-10-12T10:00:04Z'),
      foundIn: { step: 'collection', id: 'r-1000' },
    });
  });

  test('the ledger holds no claim text', () => {
    const text = serializeLedger(build(claimsInput(prBody(['| Jane checked the refund flow | pass | her laptop | tested by Jane |']))));
    assert.equal(text.includes('Jane'), false);
    assert.equal(text.includes('refund flow'), false);
  });

  test('a checked governed checkbox is reported-pass and an unchecked one unaddressed, its statement the checkbox ID', () => {
    const checked = derivedClaims(build(claimsInput(prBody([], [CHECKED]))));
    assert.deepEqual(
      checked.map((c) => ({ value: c.value, statement: c.statement, declared: c.declared, pointers: c.pointers, revision: c.revision })),
      [{ value: 'reported-pass', statement: { kind: 'checkbox', id: 'review-app' }, declared: null, pointers: null, revision: null }],
    );
    assert.equal(derivedClaims(build(claimsInput(prBody([], [UNCHECKED]))))[0]!.value, 'unaddressed');
  });

  test('a checkbox not found, or found twice, is not a claim', () => {
    assert.deepEqual(derivedClaims(build(claimsInput(prBody([], ['- [x] I tested it'])))), []);
    assert.deepEqual(derivedClaims(build(claimsInput(prBody([], [CHECKED, UNCHECKED])))), []);
  });

  test('a claims-read entry records what the place held: rows with their claims or refusals, and each checkbox', () => {
    const ledger = build(claimsInput(prBody([ROW_DOCS, '| Broken | | x | - |'], [CHECKED])));
    const [read] = ofKind(ledger, 'claims-read');
    const [row, boxClaim] = derivedClaims(ledger);
    const ref = (e: TypedEntry & { id: string }) => ({ id: e.id, ref: { seq: e.seq, hash: e.hash } });
    assert.deepEqual(
      { place: read!.place, grammar: read!.grammar, table: read!.table, checkboxes: read!.checkboxes, foundIn: read!.foundIn },
      {
        place: 'pr-body',
        grammar: 'claims-table-1',
        table: {
          result: 'read',
          rows: [
            { position: 1, hash: sha256Hex(ROW_DOCS), claim: ref(row!), refused: null },
            { position: 2, hash: sha256Hex('| Broken | | x | - |'), claim: null, refused: 'no-outcome' },
          ],
        },
        checkboxes: [{ id: 'review-app', state: 'checked', claim: ref(boxClaim!) }],
        foundIn: { step: 'collection', id: 'r-1000' },
      },
    );
    // After the claims it cites.
    assert.ok(read!.seq > boxClaim!.seq);
  });

  test('a table refused whole, or not found, is recorded with no claims', () => {
    const refused = build(claimsInput(['## Claims', '| Claim | How shown | Basis | Revision |', '|---|---|---|---|', '| CI | x | none | - |'].join('\n')));
    assert.deepEqual(ofKind(refused, 'claims-read')[0]!.table, { result: 'refused', reason: 'wrong-columns' });
    assert.deepEqual(derivedClaims(refused), []);
    assert.deepEqual(ofKind(build(claimsInput('No claims here.')), 'claims-read')[0]!.table, { result: 'not-found' });
  });

  test("claims are recorded after the run's other items and before its reviews, so an approval's snapshot can list them", () => {
    const ledger = build(claimsInput(prBody([ROW_DOCS])));
    const [claim] = derivedClaims(ledger);
    const [review] = ofKind(ledger, 'review');
    const lastOther = Math.max(...typed(ledger).filter((e) => e.kind === 'revision' || ('id' in e && e.id === 'cl-1')).map((e) => e.seq));
    assert.ok(claim!.seq > lastOther && claim!.seq < review!.seq);
  });

  test('a run with no places reads nothing, and a run with a governed section but no places records no claims', () => {
    const input = claimsInput(prBody([ROW_DOCS]));
    delete input.steps[0].places;
    const ledger = build(input);
    assert.deepEqual(derivedClaims(ledger), []);
    assert.deepEqual(ofKind(ledger, 'claims-read'), []);
  });
});

describe('claims across runs (ADR 0016, The claimant and timing)', () => {
  const runs = (...bodies: (string | null)[]) => {
    const input = claimsInput(prBody([ROW_DOCS], [UNCHECKED]));
    input.steps.push(...bodies.map((b, i) => laterRun(`r-2${i}`, `2026-10-12T11:0${i}:00Z`, b)));
    return input;
  };

  test('an unchanged claim is the same item: a later run reading the same text records nothing', () => {
    const once = build(runs());
    const twice = build(runs(prBody([ROW_DOCS], [UNCHECKED])));
    assert.equal(twice.entries.length, once.entries.length);
  });

  test('a changed row is retracted, changed in the PR body, and recorded again as a new claim', () => {
    const ledger = build(runs(prBody(['| Docs build | pass | nothing yet | - |'], [UNCHECKED])));
    const [first, boxClaim, second] = derivedClaims(ledger);
    const corrections = ofKind(ledger, 'correction');
    assert.deepEqual(
      corrections.map((c) => ({ id: c.id, corrects: c.corrects.id, actor: c.actor, reason: c.reason, at: c.at })),
      [{ id: 'claim:pr-body:1:retracted', corrects: 'claim:pr-body:1', actor: null, reason: 'changed in the PR body', at: seenAt('2026-10-12T11:00:00Z') }],
    );
    assert.equal(first!.id, 'claim:pr-body:1');
    assert.equal(boxClaim!.id, 'claim:pr-body:2');
    assert.deepEqual({ id: second!.id, value: second!.value }, { id: 'claim:pr-body:3', value: 'reported-pass' });
    assert.equal(ofKind(ledger, 'claims-read').length, 2);
  });

  test('a removed row, or one now refused, is retracted as no longer a claim in the PR body', () => {
    const removed = ofKind(build(runs(prBody([], [UNCHECKED]))), 'correction');
    assert.deepEqual(removed.map((c) => [c.corrects.id, c.reason]), [['claim:pr-body:1', 'no longer a claim in the PR body']]);
    const refused = ofKind(build(runs(prBody(['| Docs build | | nothing yet | - |'], [UNCHECKED]))), 'correction');
    assert.deepEqual(refused.map((c) => [c.corrects.id, c.reason]), [['claim:pr-body:1', 'no longer a claim in the PR body']]);
  });

  test('a row that moves to another position is a changed claim: identity is position and hash', () => {
    const ledger = build(runs(prBody(['| New first | pass | x | - |', ROW_DOCS], [UNCHECKED])));
    assert.deepEqual(
      ofKind(ledger, 'correction').map((c) => [c.corrects.id, c.reason]),
      [['claim:pr-body:1', 'changed in the PR body']],
    );
    assert.deepEqual(derivedClaims(ledger).slice(2).map((c) => (c.statement as { position: number }).position), [1, 2]);
  });

  test('a checkbox checked later is a changed claim', () => {
    const ledger = build(runs(prBody([ROW_DOCS], [CHECKED])));
    assert.deepEqual(ofKind(ledger, 'correction').map((c) => [c.corrects.id, c.reason]), [['claim:pr-body:2', 'changed in the PR body']]);
    assert.equal(derivedClaims(ledger).at(-1)!.value, 'reported-pass');
  });

  test('a run that reads no place changes nothing, and one that changes only claims still writes its collection entry', () => {
    assert.equal(build(runs(null)).entries.length, build(runs()).entries.length);
    const ledger = build(runs(prBody([], [UNCHECKED])));
    const run = ofKind(ledger, 'collection').find((c) => c.run.id === 'r-20');
    assert.ok(run !== undefined);
  });

  test('building in parts gives the same ledger as building at once (ADR 0008)', () => {
    // A run that reads the same text again resumes from the place's last read, and records nothing.
    const input = runs(prBody(['| Docs build | pass | nothing yet | - |'], [CHECKED]), prBody([], [CHECKED]), prBody([], [CHECKED]), prBody([ROW_DOCS], [CHECKED]));
    const whole = build(input);
    for (let split = 1; split < input.steps.length; split++) {
      const first = build({ ...input, steps: input.steps.slice(0, split) });
      const rest = appendToLedger(first, { ...input, steps: input.steps.slice(split) }, deps);
      assert.equal(serializeLedger({ entries: [...first.entries, ...rest] }), serializeLedger(whole), `split at ${split}`);
    }
  });

  test('the reader accepts the ledger: claims, claims-read entries, and retractions with no actor', () => {
    const ledger = build(runs(prBody(['| Docs build | pass | nothing yet | - |'], [CHECKED]), prBody([], [])));
    assert.deepEqual(readLedger(serializeLedger(ledger), deps).errors, []);
  });

  test('a retracted claim no longer counts', () => {
    const ledger = build(runs(prBody([], [UNCHECKED])));
    const retracted = new Set(ofKind(ledger, 'correction').map((c) => c.corrects.id));
    assert.deepEqual(derivedClaims(ledger).filter((c) => !retracted.has(c.id)).map((c) => c.id), ['claim:pr-body:2']);
  });
});

describe('resolution, when the claim is recorded (ADR 0016, Resolution)', () => {
  const withEvidence = (body: string, ...found: unknown[]) => {
    const input = claimsInput(body);
    input.steps[0].found.splice(4, 0, ...found);
    return input;
  };
  const pointersOf = (input: CollectedInput) => derivedClaims(build(input))[0]!.pointers;

  test("a How shown link that is a recorded evidence item's locator resolves to it", () => {
    const pointers = pointersOf(withEvidence(prBody([ROW_CI]), evidence('ev-9', A, gh('09:45:00'))));
    assert.deepEqual(pointers?.evidence.map((e) => e.id), ['ev-9']);
    assert.equal(pointers?.unresolved, 0);
  });

  test('a workflow run link resolves to each recorded check run that is one of its jobs', () => {
    const job = (id: string, n: number) => ({ ...evidence(id, A, gh('09:45:00')), locator: `https://github.com/acme/pay/actions/runs/77/job/${n}` });
    const other = { ...evidence('ev-other', A, gh('09:45:00')), locator: 'https://github.com/acme/pay/actions/runs/770/job/1' };
    const pointers = pointersOf(withEvidence(prBody(['| CI | pass | [CI](https://github.com/acme/pay/actions/runs/77) | - |']), job('ev-a', 1), other, job('ev-b', 2)));
    assert.deepEqual(pointers?.evidence.map((e) => e.id), ['ev-a', 'ev-b']);
  });

  test('a link to nothing recorded is an unresolved pointer, counted, never evidence', () => {
    const pointers = pointersOf(withEvidence(prBody(['| CI | pass | [a](https://github.com/acme/pay/runs/ev-9) and https://ci.example/1 | - |'])));
    assert.deepEqual(pointers, { evidence: [], unresolved: 2 });
  });

  test('evidence recorded after the claim never changes its resolution', () => {
    const input = claimsInput(prBody([ROW_CI]));
    input.steps.push(laterRun('r-20', '2026-10-12T11:00:00Z', prBody([ROW_CI]), [evidence('ev-9', A, gh('10:59:00'))]));
    const ledger = build(input);
    assert.deepEqual(derivedClaims(ledger).map((c) => c.pointers), [{ evidence: [], unresolved: 1 }]);
  });

  test('a declared revision resolves to a recorded commit by its full SHA or a unique prefix, else unknown', () => {
    const OTHER = 'a1b2a1b2'.padEnd(40, 'c');
    const revisionOf = (declared: string) => {
      const input = withEvidence(prBody([`| CI | pass | x | ${declared} |`]), { type: 'commit', sha: OTHER, tree: '7ee1'.repeat(10), parents: [BASE], at: gh('09:39:00') });
      return derivedClaims(build(input))[0]!.revision;
    };
    const ledger = build(withEvidence(prBody([]), { type: 'commit', sha: OTHER, tree: '7ee1'.repeat(10), parents: [BASE], at: gh('09:39:00') }));
    const commitA = ofKind(ledger, 'revision').find((r) => r.sha === A)!;
    const resolved = revisionOf(A) as { sha: string; ref: { seq: number } };
    assert.equal(resolved.sha, A);
    assert.equal(resolved.ref.seq, commitA.seq);
    assert.equal((revisionOf(A.slice(0, 9)) as { sha: string }).sha, A);
    assert.equal((revisionOf(OTHER.slice(0, 9)) as { sha: string }).sha, OTHER);
    // `a1b2a1b` starts both commits: ambiguous.
    assert.equal(revisionOf(A.slice(0, 7)), 'unknown');
    assert.equal(revisionOf('deadbee'), 'unknown');
    assert.equal(revisionOf('uncommitted'), 'unknown');
    assert.equal(revisionOf('-'), 'unknown');
    assert.equal(revisionOf('on staging'), 'unknown');
  });
});

describe('when a claim existed: the pilotbook-seen basis (ADR 0016, amending ADR 0003, Time)', () => {
  test('it existed at an approval more than the skew tolerance after the run that saw it, and is otherwise timing unknown, never after', () => {
    const seen = seenAt('2026-10-12T10:00:00Z');
    assert.equal(timing(seen, gh('10:05:01')), 'existed');
    assert.equal(timing(seen, gh('10:05:00')), 'timing-unknown');
    assert.equal(timing(seen, gh('09:00:00')), 'timing-unknown');
    assert.equal(timing(seen, { basis: 'pilotbook-recorded', time: '2026-10-12T10:00:01Z' }), 'existed');
    assert.equal(timing(seen, { basis: 'pilotbook-recorded', time: '2026-10-12T10:00:00Z' }), 'timing-unknown');
    assert.equal(timing(seen, { basis: 'unknown' }), 'timing-unknown');
  });

  test("a claim first seen by the run that records an approval is timing unknown in that approval's snapshot", () => {
    const ledger = build(claimsInput(prBody([ROW_DOCS])));
    const [claim] = derivedClaims(ledger);
    const snapshot = ofKind(ledger, 'review')[0]!.snapshot!;
    assert.ok(snapshot.timingUnknown.some((r) => r.id === claim!.id));
    assert.ok(!snapshot.existed.some((r) => r.id === claim!.id));
  });

  test("a claim seen by a run that ended before an approval existed at it", () => {
    const input = claimsInput(prBody([ROW_DOCS]));
    input.steps[2].found.unshift({ type: 'review', id: 'rv-2', reviewer: 'act-9', state: 'approved', commit: A, dismisses: null, dismissedBy: null, at: gh('10:39:00') });
    const ledger = build(input);
    const [claim] = derivedClaims(ledger);
    const approval = ofKind(ledger, 'review').find((r) => r.id === 'rv-2')!;
    assert.ok(approval.snapshot!.existed.some((r) => r.id === claim!.id));
  });
});
