import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import type { CollectedInput } from '../src/input/collected.ts';
import { buildLedger } from '../src/ledger/build.ts';
import type { EvidenceSnapshot, SupportedDimensions, TypedEntry } from '../src/ledger/entries.ts';
import { canonicalize } from '../src/ledger/jcs.ts';
import type { EntryKind, Ledger } from '../src/ledger/ledger.ts';
import { supportProblems } from '../src/ledger/support.ts';
import { A, BASE, C, changedPaths, evidence, evidenceLink, gh, jira, linkedEvidence, mutable, OB_HASH, pb, producer, pullRequest, workedInput } from './input-builder.ts';

// The ledger built from collected input (ADR 0003): envelope, chain, snapshots at
// approvals, revised snapshots after late collection, and assessments. The
// end-to-end fixture tests in packages/cli check the report built from it; these
// check the ledger itself.

const sha256Hex = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');
const deps = { sha256Hex, recordedBy: 'pilotbook-core-test' };
const build = (input: CollectedInput) => buildLedger(input, deps);

const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const ofKind = <K extends EntryKind>(ledger: Ledger, kind: K) => typed(ledger).filter((e): e is TypedEntry<K> => e.kind === kind);
const byItem = (ledger: Ledger, id: string) => typed(ledger).find((e) => 'id' in e && e.id === id);
const values = (d: SupportedDimensions) => Object.fromEntries(Object.entries(d).map(([k, v]) => [k, v.value])) as Record<keyof SupportedDimensions, string>;
const ids = (xs: readonly { id: string }[]) => xs.map((x) => x.id).sort();
const approval = (ledger: Ledger, id: string) => {
  const entry = ofKind(ledger, 'review').find((e) => e.id === id);
  assert.ok(entry?.snapshot, `no approval ${id}`);
  return entry as TypedEntry<'review'> & { snapshot: EvidenceSnapshot };
};
const latestSnapshot = (ledger: Ledger, review: string): EvidenceSnapshot =>
  ofKind(ledger, 'snapshot-revised').filter((e) => e.of.id === review).at(-1)?.snapshot ?? approval(ledger, review).snapshot;
const dims = (s: EvidenceSnapshot, obligation = 'ob-1') => values(s.obligations.find((o) => o.obligation.id === obligation)!.dimensions);

/** Adds an operator step (human judgments come only from operator actions). */
function withOperator(input: any, at: string, found: unknown[], index: number): void {
  input.steps.splice(index, 0, { kind: 'operator', runBy: 'person', id: `op-${index}`, at, found });
}

describe('the envelope and the chain', () => {
  const ledger = build(workedInput());

  test('entry kinds follow the collected steps, with approvals last in their run', () => {
    assert.deepEqual(
      typed(ledger).map((e) => e.kind),
      [
        'opened', 'governance',
        'collection', 'actor', 'actor', 'participant', 'revision', 'participant', 'link', 'obligation', 'claim', 'review', 'assessment',
        'collection', 'evidence', 'link', 'evidence', 'link', 'snapshot-revised', 'assessment',
        'collection', 'merge',
      ],
    );
  });

  test('every entry carries the envelope: version, tenant, mode, recorder, and recording time from the caller', () => {
    const times = typed(ledger).map((e) => e.recordedAt);
    assert.deepEqual([...new Set(times)], ['2026-10-12T10:00:04Z', '2026-10-12T10:30:05Z', '2026-10-12T10:41:03Z']);
    for (const e of typed(ledger)) {
      assert.equal(e.v, 1);
      assert.equal(e.tenant, 't1');
      assert.equal(e.mode, 'shadow');
      assert.equal(e.recordedBy, 'pilotbook-core-test');
    }
    assert.deepEqual(ofKind(ledger, 'opened')[0]!.change, { host: 'github.com', owner: 'acme', repo: 'pay', number: 42 });
  });

  test('seq has no gaps, prev is the previous hash, and hash is SHA-256 of the JCS form without hash', () => {
    typed(ledger).forEach((e, i) => {
      assert.equal(e.seq, i);
      assert.equal(e.prev, i === 0 ? null : typed(ledger)[i - 1]!.hash);
      const { hash, ...rest } = e;
      assert.equal(hash, sha256Hex(canonicalize(rest)));
      assert.match(hash, /^[0-9a-f]{64}$/);
    });
  });

  test('the hash function is injected: a different one gives different hashes and the same content', () => {
    const other = buildLedger(workedInput(), { ...deps, sha256Hex: (t) => sha256Hex(`x${t}`) });
    assert.notEqual(other.entries[0]!.hash, ledger.entries[0]!.hash);
    assert.deepEqual(other.entries.map((e) => e.kind), ledger.entries.map((e) => e.kind));
  });

  test('building twice gives the same ledger', () => {
    assert.deepEqual(build(workedInput()), ledger);
  });

  test('items reference the run they came in with', () => {
    assert.deepEqual((byItem(ledger, 'ev-1') as TypedEntry<'evidence'>).foundIn, { step: 'collection', id: 'r-1006' });
    assert.deepEqual(ofKind(ledger, 'collection').map((e) => e.run.id), ['r-1000', 'r-1006', 'r-1041']);
  });

  test('invalid input is refused, not recorded', () => {
    const input = mutable(workedInput());
    input.steps[0].found[8].commit = 'a1b2a1b';
    assert.throws(() => build(input), /collected input is invalid[\s\S]*40-character SHA/);
  });

  test('an input with no steps is refused: there is nothing to open the ledger with', () => {
    const input = mutable(workedInput());
    input.steps = [];
    assert.throws(() => build(input), /no collection run or operator action/);
  });
});

describe('actors and independence (ADR 0003, Actors)', () => {
  test('a bot on the governed AI list is human no and AI yes; a user account establishes nothing', () => {
    const ledger = build(workedInput());
    const bot = byItem(ledger, 'act-9') as TypedEntry<'actor'>;
    assert.deepEqual([bot.human.value, bot.human.basis, bot.ai.value, bot.ai.basis], ['no', 'platform-bot-account', 'yes', 'governed-ai-apps']);
    const user = byItem(ledger, 'act-7') as TypedEntry<'actor'>;
    assert.deepEqual([user.human.value, user.human.basis, user.ai.value, user.ai.basis], ['unknown', 'none', 'unknown', 'none']);
  });

  test('a bot on the automation list is AI no; a bot on no list is AI unknown', () => {
    const input = mutable(workedInput());
    input.steps[0].found.splice(2, 0, { type: 'actor', id: 'act-d', account: 'bot', app: 'dependabot' }, { type: 'actor', id: 'act-x', account: 'bot', app: 'mystery' });
    const ledger = build(input);
    assert.deepEqual([(byItem(ledger, 'act-d') as TypedEntry<'actor'>).ai.value, (byItem(ledger, 'act-d') as TypedEntry<'actor'>).ai.basis], ['no', 'governed-automation-apps']);
    assert.deepEqual([(byItem(ledger, 'act-x') as TypedEntry<'actor'>).human.value, (byItem(ledger, 'act-x') as TypedEntry<'actor'>).ai.value], ['no', 'unknown']);
  });

  test('a governed roster states both facts', () => {
    const input = mutable(workedInput());
    input.tenant.governed.roster = [{ actor: 'act-7', human: 'yes', ai: 'no', roles: [] }];
    const user = byItem(build(input), 'act-7') as TypedEntry<'actor'>;
    assert.deepEqual([user.human.value, user.human.basis, user.ai.value, user.ai.basis], ['yes', 'governed-roster', 'no', 'governed-roster']);
  });

  test('without an established prompter, an approver who is not the author is independence unknown', () => {
    const ledger = build(workedInput());
    assert.equal(approval(ledger, 'rv-1').independence?.value, 'unknown');
    assert.equal((byItem(ledger, 'pa-2') as TypedEntry<'participant'>).knownBy, 'producer-claim');
    assert.equal((byItem(ledger, 'pa-1') as TypedEntry<'participant'>).knownBy, 'platform');
  });

  test('the author approving is not independent', () => {
    const input = mutable(workedInput());
    input.steps[0].found[8].reviewer = 'act-7';
    assert.equal(approval(build(input), 'rv-1').independence?.value, 'not-independent');
  });

  test('a prompter from a governed source makes other approvers independent, and the prompter not', () => {
    const input = mutable(workedInput());
    input.tenant.governed.prompterSources = ['agent-run-log'];
    input.steps[0].found.splice(3, 0, { type: 'participant', id: 'pa-3', role: 'prompter', actor: 'act-7', source: 'agent-run-log', detail: 'run 1', at: gh('09:00:00') });
    const ledger = build(input);
    assert.equal(approval(ledger, 'rv-1').independence?.value, 'independent');
    assert.equal((byItem(ledger, 'pa-3') as TypedEntry<'participant'>).knownBy, 'governed-source');
  });

  /** Adds a governed prompter source and one prompter participant per actor, in this order, before the approval. */
  const withPrompters = (input: any, actors: (string | null)[]) => {
    input.tenant.governed.prompterSources = ['agent-run-log'];
    input.steps[0].found.splice(3, 0, ...actors.map((actor, i) => ({ type: 'participant', id: `pa-p${i}`, role: 'prompter', actor, source: 'agent-run-log', detail: `run ${i}`, at: gh('09:00:00') })));
  };

  test('every governed prompter is compared: an approver who is any of them is not independent, wherever it was recorded', () => {
    for (const order of [['act-9', 'act-7'], ['act-7', 'act-9']]) {
      const input = mutable(workedInput());
      withPrompters(input, order);
      const independence = approval(build(input), 'rv-1').independence;
      assert.equal(independence?.value, 'not-independent', `prompters recorded as ${order.join(', ')}`);
      assert.match(independence?.why ?? '', /prompter/);
    }
  });

  test('a governed prompter with no account leaves an approver other than the author independence unknown', () => {
    const input = mutable(workedInput());
    withPrompters(input, ['act-7', null]);
    const independence = approval(build(input), 'rv-1').independence;
    assert.equal(independence?.value, 'unknown');
    assert.match(independence?.why ?? '', /no account/);
    const author = mutable(workedInput());
    withPrompters(author, [null]);
    author.steps[0].found.at(-1).reviewer = 'act-7';
    assert.equal(approval(build(author), 'rv-1').independence?.value, 'not-independent');
  });

  test('without a PR author account to compare with, an established prompter does not make an approver independent', () => {
    const missing = mutable(workedInput());
    missing.steps[0].found.splice(2, 1);
    withPrompters(missing, ['act-7']);
    assert.equal(approval(build(missing), 'rv-1').independence?.value, 'unknown');
    const nameless = mutable(workedInput());
    nameless.steps[0].found[2].actor = null;
    withPrompters(nameless, ['act-7']);
    assert.equal(approval(build(nameless), 'rv-1').independence?.value, 'unknown');
  });

  test('a prompter named only in a producer claim establishes nothing', () => {
    const input = mutable(workedInput());
    input.steps[0].found.splice(3, 0, { type: 'participant', id: 'pa-3', role: 'prompter', actor: 'act-7', source: 'pr-body', detail: 'says so', at: gh('09:00:00') });
    assert.equal(approval(build(input), 'rv-1').independence?.value, 'unknown');
  });

  test('a review with no account is independence unknown', () => {
    const input = mutable(workedInput());
    input.steps[0].found[8].reviewer = null;
    assert.equal(approval(build(input), 'rv-1').independence?.value, 'unknown');
  });

  test('a non-approval review carries no independence and no snapshot', () => {
    const input = mutable(workedInput());
    input.steps[0].found[8].state = 'commented';
    const review = byItem(build(input), 'rv-1') as TypedEntry<'review'>;
    assert.deepEqual([review.independence, review.snapshot], [null, null]);
  });
});

describe('changed paths (ADR 0007, 2026-10-14 amendment)', () => {
  test('are recorded as collected, with the run they came in with', () => {
    const input = mutable(workedInput());
    const item = changedPaths('cp-1', A, { complete: false, paths: [{ path: 'ci/old.yml', previous: '.github/workflows/old.yml' }] });
    input.steps[0].found.splice(4, 0, item);
    const { type: _, ...fields } = item;
    const entry = byItem(build(input), 'cp-1') as TypedEntry<'changed-paths'>;
    assert.equal(entry.kind, 'changed-paths');
    const { v: _v, seq: _s, prev: _p, hash: _h, tenant: _t, mode: _m, kind: _k, recordedAt: _r, recordedBy: _b, ...body } = entry;
    assert.deepEqual(body, { ...fields, foundIn: { step: 'collection', id: 'r-1000' } });
  });

  test('change no snapshot or assessment: nothing derives from them yet', () => {
    const input = mutable(workedInput());
    input.steps[0].found.splice(4, 0, changedPaths('cp-1', A, { paths: [{ path: '.github/workflows/ci.yml', previous: null }] }));
    const valuesOf = (ledger: Ledger) => ofKind(ledger, 'assessment').map((e) => values(e.dimensions));
    assert.deepEqual(valuesOf(build(input)), valuesOf(build(workedInput())));
    assert.deepEqual(dims(latestSnapshot(build(input), 'rv-1')), dims(latestSnapshot(build(workedInput()), 'rv-1')));
  });
});

describe('snapshots (ADR 0003, Time)', () => {
  test("the worked example: the approval's snapshot holds only the claim", () => {
    const s = approval(build(workedInput()), 'rv-1').snapshot;
    assert.deepEqual([ids(s.existed), ids(s.timingUnknown), s.revision, s.skewToleranceSeconds], [['cl-1', 'lk-1'], [], A, 300]);
    assert.deepEqual(dims(s), { authority: 'unknown', claim: 'reported-pass', basis: 'assertion-only', provenance: 'unknown', revision: 'unknown', sufficiency: 'unknown' });
  });

  test('evidence that existed but was collected later enters a revised snapshot, and the original stays', () => {
    const ledger = build(workedInput());
    const revised = ofKind(ledger, 'snapshot-revised');
    assert.equal(revised.length, 1);
    assert.deepEqual(revised[0]!.of, { id: 'rv-1', ref: { seq: approval(ledger, 'rv-1').seq, hash: approval(ledger, 'rv-1').hash } });
    assert.deepEqual(ids(revised[0]!.snapshot.existed), ['cl-1', 'ev-1', 'lk-1', 'lk-ev-1-ob-1']);
    assert.deepEqual(dims(revised[0]!.snapshot), { authority: 'unknown', claim: 'reported-pass', basis: 'artifact-with-claim', provenance: 'established', revision: 'match-established', sufficiency: 'unknown' });
    assert.deepEqual(ids(approval(ledger, 'rv-1').snapshot.existed), ['cl-1', 'lk-1']);
  });

  test('evidence after the approval never enters its snapshot', () => {
    const ledger = build(workedInput());
    for (const s of [approval(ledger, 'rv-1').snapshot, latestSnapshot(ledger, 'rv-1')]) {
      assert.ok(!s.existed.some((i) => i.id === 'ev-2'));
      assert.ok(!s.timingUnknown.some((i) => i.id === 'ev-2'));
    }
  });

  test('a later run that finds only later evidence revises nothing', () => {
    const input = mutable(workedInput());
    input.steps[1].found = [...linkedEvidence('ev-2', A, gh('10:20:00'))];
    assert.equal(ofKind(build(input), 'snapshot-revised').length, 0);
  });

  // The rule, both ways: existed exactly when both times are platform- or pilotbook-recorded,
  // the item's is strictly earlier, and across clocks the gap exceeds 300 seconds.
  const timingCases: [string, ReturnType<typeof gh> | { basis: 'unknown' }, 'existed' | 'timing-unknown' | 'after'][] = [
    ['same clock, one second earlier', gh('09:54:59'), 'existed'],
    ['same clock, equal', gh('09:55:00'), 'timing-unknown'],
    ['same clock, one second later', gh('09:55:01'), 'after'],
    ['other clock, 301 seconds earlier', jira('09:49:59'), 'existed'],
    ['other clock, exactly 300 seconds earlier', jira('09:50:00'), 'timing-unknown'],
    ['other clock, 299 seconds later', jira('09:59:59'), 'timing-unknown'],
    ['other clock, 301 seconds later', jira('10:00:01'), 'after'],
    ['producer-reported, long before', producer('08:00:00'), 'timing-unknown'],
    ['unknown time', { basis: 'unknown' }, 'timing-unknown'],
  ];
  for (const [name, at, want] of timingCases) {
    test(`timing: ${name} is ${want}`, () => {
      const input = mutable(workedInput());
      input.steps[0].found.splice(7, 0, { ...evidence('ev-t', A, at), producer: { identifiedBy: 'uploader', name: 'someone', runner: 'repo-workflow' } }, evidenceLink('ev-t', at));
      const s = approval(build(input), 'rv-1').snapshot;
      const got = s.existed.some((i) => i.id === 'ev-t') ? 'existed' : s.timingUnknown.some((i) => i.id === 'ev-t') ? 'timing-unknown' : 'after';
      assert.equal(got, want);
    });
  }

  test("timing across Pilotbook's clock and GitHub's: an operator judgment counts only beyond the tolerance", () => {
    const judged = (approvedAt: string) => {
      const input = mutable(workedInput());
      const [review] = input.steps[0].found.splice(8, 1);
      review.at = gh(approvedAt);
      input.steps[1].found.push(review);
      withOperator(input, '2026-10-12T10:10:00Z', [{ type: 'sufficiency', id: 'su-1', obligation: 'ob-1', actor: 'act-7', value: 'needs-review', scope: 's', revision: A, reason: 'r', evidence: [], coversWholeCriterion: false, at: pb('10:10:00') }], 1);
      const s = approval(build(input), 'rv-1').snapshot;
      return s.existed.some((i) => i.id === 'su-1') ? 'existed' : s.timingUnknown.some((i) => i.id === 'su-1') ? 'timing-unknown' : 'after';
    };
    assert.equal(judged('10:15:01'), 'existed');
    assert.equal(judged('10:15:00'), 'timing-unknown');
  });

  test('items later in the same run as an approval are in its original snapshot', () => {
    const input = mutable(workedInput());
    input.steps[0].found.push(...linkedEvidence('ev-0', A, gh('09:45:00')));
    const ledger = build(input);
    assert.deepEqual(ids(approval(ledger, 'rv-1').snapshot.existed), ['cl-1', 'ev-0', 'lk-1', 'lk-ev-0-ob-1']);
    assert.ok(approval(ledger, 'rv-1').seq > byItem(ledger, 'ev-0')!.seq);
  });

  test('timing-unknown items never count toward the dimensions', () => {
    const input = mutable(workedInput());
    input.steps[0].found.splice(7, 0, ...linkedEvidence('ev-t', A, gh('09:55:00')));
    const s = approval(build(input), 'rv-1').snapshot;
    assert.deepEqual(ids(s.timingUnknown), ['ev-t', 'lk-ev-t-ob-1']);
    assert.equal(dims(s).basis, 'assertion-only');
  });
});

describe('derivation rules not changed by ADR 0007 yet, or tested in derivation.test.ts (docs/ledger-format.md, Derivation)', () => {
  /** The ledger's last assessment of ob-1, at the head. */
  const assess = (input: CollectedInput) => {
    const a = ofKind(build(input), 'assessment').filter((e) => e.obligation.id === 'ob-1').at(-1)!;
    return { at: a.revision, ...values(a.dimensions) };
  };

  test('authority is unknown with no authorization (the rules are tested in obligations.test.ts)', () => {
    assert.equal(assess(workedInput()).authority, 'unknown');
  });

  test('basis: artifact-with-claim with evidence, assertion-only with only a claim, none with neither', () => {
    assert.equal(assess(workedInput()).basis, 'artifact-with-claim');
    const claimOnly = mutable(workedInput());
    claimOnly.steps[1].found = [{ type: 'commit', sha: 'e'.repeat(40), tree: 'f'.repeat(40), parents: [A], at: producer('10:10:00') }];
    claimOnly.steps[2].found[0].headAtMerge = 'e'.repeat(40);
    claimOnly.steps[1].head = claimOnly.steps[2].head = 'e'.repeat(40);
    assert.equal(assess(claimOnly).basis, 'assertion-only');
    const nothing = mutable(claimOnly);
    nothing.steps[0].found.splice(7, 1);
    assert.deepEqual([assess(nothing).basis, assess(nothing).claim], ['none', 'unaddressed']);
  });

  test('provenance: established when the platform identifies a producer, claimed for an uploader, unknown otherwise', () => {
    const prov = (identifiedBy: string) => {
      const input = mutable(workedInput());
      input.steps[1].found = [{ ...evidence('ev-1', A, gh('09:50:00')), producer: { identifiedBy, name: 'x', runner: 'repo-workflow' } }, evidenceLink('ev-1', gh('09:50:00'))];
      return values(ofKind(build(input), 'assessment').at(-1)!.dimensions).provenance;
    };
    assert.deepEqual([prov('platform'), prov('uploader'), prov('unknown')], ['established', 'claimed', 'unknown']);
  });

  test('a retracted item stops counting from the retraction on', () => {
    const input = mutable(workedInput());
    withOperator(input, '2026-10-12T10:35:00Z', [{ type: 'correction', id: 'co-1', corrects: 'ev-1', action: 'retract', actor: 'act-7', reason: 'Wrong run.', at: pb('10:35:00') }], 2);
    input.steps[1].found = [...linkedEvidence('ev-1', A, gh('09:50:00'))];
    const ledger = build(input);
    const [before, after] = ofKind(ledger, 'assessment').slice(-2).map((e) => values(e.dimensions));
    assert.equal(before!.basis, 'artifact-with-claim');
    assert.equal(after!.basis, 'assertion-only');
    assert.deepEqual((byItem(ledger, 'co-1') as TypedEntry<'correction'>).corrects, { id: 'ev-1', ref: { seq: byItem(ledger, 'ev-1')!.seq, hash: byItem(ledger, 'ev-1')!.hash } });
  });

  test('assessments are at the head at merge, and appended only when the state changes', () => {
    const input = mutable(workedInput());
    input.steps[1].found.push({ type: 'commit', sha: 'e'.repeat(40), tree: 'f'.repeat(40), parents: [A], at: producer('10:25:00') });
    input.steps[2].found[0].headAtMerge = 'e'.repeat(40);
    input.steps[1].head = input.steps[2].head = 'e'.repeat(40);
    input.steps[2].found[0].landed = C;
    const assessments = ofKind(build(input), 'assessment');
    assert.deepEqual(assessments.map((a) => a.revision), [A, 'e'.repeat(40)]);
    assert.equal(values(assessments.at(-1)!.dimensions).revision, 'mismatch-established');
  });
});

describe('support (ADR 0003, Support for dimension values)', () => {
  test('every value that asserts something cites entries that resolve', () => {
    const ledger = build(workedInput());
    const all = [...ofKind(ledger, 'assessment').map((a) => a.dimensions), ...ofKind(ledger, 'snapshot-revised').flatMap((s) => s.snapshot.obligations.map((o) => o.dimensions))];
    for (const d of all) {
      for (const v of Object.values(d)) {
        for (const r of v.support) assert.equal(ledger.entries[r.seq]?.hash, r.hash);
      }
      if (d.provenance.value === 'established') assert.ok(d.provenance.support.some((r) => ledger.entries[r.seq]!.kind === 'evidence'));
      if (d.revision.value === 'match-established') {
        assert.ok(d.revision.support.some((r) => ledger.entries[r.seq]!.kind === 'revision'));
        assert.ok(d.revision.support.some((r) => ledger.entries[r.seq]!.kind === 'evidence'));
      }
    }
  });
});

describe('the writer refuses a value without its support (ADR 0003)', () => {
  const ledger = build(workedInput());
  const assessment = ofKind(ledger, 'assessment').at(-1)!;
  const ev = byItem(ledger, 'ev-1')!;
  const rev = typed(ledger).find((e) => e.kind === 'revision')!;
  const r = (e: { seq: number; hash: string }) => ({ seq: e.seq, hash: e.hash });
  const with_ = (change: Partial<SupportedDimensions>) => supportProblems({ ...assessment.dimensions, ...change }, A, entries);
  // A pull_request run on A, and the same run with its ranOn edited to claim A (ADR 0007, Where evidence ran).
  const prEv = { ...(ev as unknown as TypedEntry<'evidence'>), seq: ledger.entries.length, id: 'ev-pr', run: pullRequest(A), ranOn: { basis: 'merge-of-head', head: A } as const };
  const forged = { ...prEv, seq: prEv.seq + 1, id: 'ev-forged', ranOn: { basis: 'platform-reported', sha: A } as const };
  // A commit status its poster attached to A (ADR 0007, 2026-10-15 amendment).
  const stEv = { ...prEv, seq: prEv.seq + 2, id: 'ev-st', evidenceKind: 'commit-status', name: 'ci/circleci: test', producer: { identifiedBy: 'uploader', name: 'ci/circleci: test', runner: 'unknown' }, poster: 'act-7', run: { source: 'status', context: 'ci/circleci: test', state: 'success', sha: A }, ranOn: { basis: 'poster-stated', sha: A } } as const;
  const entries = [...ledger.entries, prEv, forged, stEv] as unknown as typeof ledger.entries;

  test("the ledger's own assessment is supported", () => {
    assert.deepEqual(with_({}), []);
  });
  const cases: [string, Partial<SupportedDimensions>, RegExp][] = [
    ['provenance established with no evidence', { provenance: { value: 'established', support: [] } }, /provenance: established needs evidence/],
    ['revision match with no revision entry', { revision: { value: 'match-established', support: [r(ev)] } }, /needs the assessed commit/],
    ['revision match with only evidence elsewhere', { revision: { value: 'match-established', support: [r(rev)] } }, /needs evidence whose platform-reported commit is/],
    ['revision mismatch for evidence that matches', { revision: { value: 'mismatch-established', support: [r(rev), r(ev)] } }, /is not/],
    ['authority approved with no authorization', { authority: { value: 'approved-requirement', support: [r(byItem(ledger, 'ob-1')!)] } }, /needs an authorization of the obligation's content hash by a governed rule/],
    ['a trusted check, though the evidence records no trust rule', { basis: { value: 'approved-trusted-check-result', support: [r(ev)] } }, /approved-trusted-check-result needs evidence that meets the trust rule it records/],
    ['human confirmation with no judgment', { sufficiency: { value: 'human-confirmed-in-scope', support: [r(byItem(ledger, 'act-7')!)] } }, /needs the judgment/],
    ['insufficient with no judgment', { sufficiency: { value: 'insufficient', support: [] } }, /needs the judgment/],
    ['revision match from a merge of the head, which nothing places on it', { revision: { value: 'match-established', support: [r(rev), r(prEv)] } }, /needs evidence whose platform-reported commit is/],
    ['a ranOn that does not follow its recorded run', { revision: { value: 'match-established', support: [r(rev), r(forged)] } }, /needs evidence whose platform-reported commit is/],
    ['revision match from a status its poster attached to the head (2026-10-15 amendment)', { revision: { value: 'match-established', support: [r(rev), r(stEv)] } }, /needs evidence whose platform-reported commit is/],
    ['provenance from evidence the basis does not cite', { provenance: { value: 'established', support: [r(byItem(ledger, 'ev-2')!)] } }, /must cite the same evidence: one coherent set/],
    ['basis other than the cited evidence gives', { basis: { value: 'assertion-only', support: assessment.dimensions.basis.support } }, /basis: assertion-only, but the evidence cited gives artifact-with-claim/],
    ['provenance other than the cited evidence gives', { provenance: { value: 'claimed', support: assessment.dimensions.basis.support } }, /provenance: claimed, but the evidence cited gives established/],
    ['a reference whose hash does not match', { claim: { value: 'reported-pass', support: [{ seq: ev.seq, hash: '0'.repeat(64) }] } }, /doesn't resolve/],
  ];
  for (const [name, change, problem] of cases) {
    test(name, () => assert.ok(with_(change).some((p) => problem.test(p)), with_(change).join('\n')));
  }

  test('revision mismatch from a merged head that is another commit is supported', () => {
    const other = { ...prEv, run: pullRequest(BASE), ranOn: { basis: 'merge-of-head', head: BASE } as const };
    const set = { basis: { value: 'artifact-with-claim', support: [r(other)] }, provenance: { value: 'established', support: [r(other)] }, revision: { value: 'mismatch-established', support: [r(rev), r(other)] } } as const;
    assert.deepEqual(supportProblems({ ...assessment.dimensions, ...set }, A, [...ledger.entries, other] as unknown as typeof ledger.entries), []);
  });

  test('revision mismatch from a status its poster attached to another commit is supported (2026-10-15 amendment)', () => {
    const other = { ...stEv, seq: prEv.seq, run: { ...stEv.run, sha: BASE }, ranOn: { basis: 'poster-stated', sha: BASE } as const };
    const set = { basis: { value: 'artifact-with-claim', support: [r(other)] }, provenance: { value: 'claimed', support: [r(other)] }, revision: { value: 'mismatch-established', support: [r(rev), r(other)] } } as const;
    assert.deepEqual(supportProblems({ ...assessment.dimensions, ...set }, A, [...ledger.entries, other] as unknown as typeof ledger.entries), []);
  });

  test('human confirmation from an actor whose human fact is unknown', () => {
    const input = mutable(workedInput());
    input.steps.splice(2, 0, { kind: 'operator', runBy: 'person', id: 'op-1', at: '2026-10-12T10:35:00Z', found: [{ type: 'sufficiency', id: 'su-1', obligation: 'ob-1', actor: 'act-7', value: 'human-confirmed-in-scope', scope: 's', revision: A, reason: 'r', evidence: ['ev-1'], coversWholeCriterion: true, at: pb('10:35:00') }] });
    const l = build(input);
    const su = byItem(l, 'su-1')!;
    const problems = supportProblems({ ...assessment.dimensions, sufficiency: { value: 'human-confirmed-in-scope', support: [r(su), r(byItem(l, 'act-7')!)] } }, A, l.entries);
    assert.ok(problems.some((p) => /human fact is yes, not unknown/.test(p)), problems.join('\n'));
  });
});
