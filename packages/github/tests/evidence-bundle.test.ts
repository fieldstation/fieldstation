import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import {
  EVIDENCE_BUNDLE_SCHEMA,
  sealEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from '@fieldstationsh/core';

import {
  assertBundleMatchesChange,
  bundleMatchesPublishHead,
  collect,
  formatRunVerificationSection,
  openTenant,
  readEvidenceBundleFile,
  readLedgerFile,
  readLocalRun,
  resolveBundlePaths,
  sha256Hex,
  type Fetch,
  type GitHubResponse,
} from '../src/index.ts';

const dir = mkdtempSync(join(tmpdir(), 'fieldstation-gh-bundle-'));
after(() => rmSync(dir, { recursive: true, force: true }));

const BASE_SHA = '1111111111111111111111111111111111111111';
const MERGE_BASE_SHA = '2222222222222222222222222222222222222222';
const C1_SHA = 'f242075aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const TREE_SHA = '6666666666666666666666666666666666666666';

function sampleBody(
  overrides: Partial<VerificationEvidenceBundleBody> = {},
): VerificationEvidenceBundleBody {
  const pngHash = sha256Hex('fake-png-bytes');
  return {
    schema: EVIDENCE_BUNDLE_SCHEMA,
    exported_at: '2026-12-18T10:00:00Z',
    change: {
      host: 'github.com',
      repo: 'acme/shop',
      pr: 1,
      head_sha: C1_SHA,
      checked_sha: C1_SHA,
      build_state: 'known',
      pr_head_served: true,
    },
    run: {
      id: 'verify-001',
      kind: 'review',
      follows: null,
      started_at: '2026-12-18T09:55:00Z',
      ended_at: '2026-12-18T09:59:00Z',
      end: 'completed',
      change_verified: true,
    },
    execution: {
      executor_kind: 'claude-code',
      model: 'claude-sonnet-4-6',
      confinement: 'agent-settings',
      guarantees: {
        confined: false,
        fenced: true,
        captures_by_fieldstation: 1,
        passwords_hidden_count: 1,
        own_agent: false,
      },
      initiated_by: {
        actor_id: 'act-123456789abc',
        github_login_hash: sha256Hex('alice'),
        is_pr_author: false,
      },
    },
    risk_and_scope: {
      depth: 'standard',
      tier: 'high',
      matched_areas: [{ name: 'checkout', risk: 'high' }],
      skipped_reason: null,
    },
    checks: [
      {
        id: 'chk-1',
        text_hash: sha256Hex('Checkout works'),
        source: 'ticket',
        outcome: 'passed',
        basis: 'seen',
        evidence_hashes: [pngHash],
      },
    ],
    limits: [],
    findings: [],
    human_post: null,
    ...overrides,
  };
}

describe('evidence-bundle reading, local run handoff, and collect ingestion', () => {
  test('reads valid bundles and rejects tampered, secret-bearing, or @-mention bundles', () => {
    const validPath = join(dir, 'valid.json');
    const valid = sealEvidenceBundle(sampleBody(), sha256Hex, true);
    writeFileSync(validPath, JSON.stringify(valid, null, 2));
    assert.equal(readEvidenceBundleFile(validPath).run.id, 'verify-001');

    const tamperedPath = join(dir, 'tampered.json');
    writeFileSync(tamperedPath, JSON.stringify({ ...valid, run: { ...valid.run, id: 'tampered' } }));
    assert.throws(() => readEvidenceBundleFile(tamperedPath), /bundle_sha256/);

    const secretPath = join(dir, 'secret.json');
    const withSecret = sealEvidenceBundle(
      sampleBody({
        risk_and_scope: {
          ...sampleBody().risk_and_scope,
          skipped_reason: 'ghp_123456789012345678901234567890123456',
        },
      }),
      sha256Hex,
      true,
    );
    writeFileSync(secretPath, JSON.stringify(withSecret));
    assert.throws(() => readEvidenceBundleFile(secretPath), /secret or credential/);

    assert.throws(
      () =>
        assertBundleMatchesChange(valid, {
          host: 'github.com',
          owner: 'acme',
          repo: 'other',
          number: 1,
        }),
      /not github\.com\/acme\/other#1/,
    );
  });

  test('readLocalRun resolves only hash-verified captures and enforces publish head checks', () => {
    const tenantRoot = join(dir, 'run-tenant');
    const tenant = openTenant(tenantRoot, 'acme');
    const runDir = join(tenantRoot, 'runs', 'verify-001');
    const capturesDir = join(runDir, 'captures');
    mkdirSync(capturesDir, { recursive: true });

    const valid = sealEvidenceBundle(sampleBody(), sha256Hex, true);
    writeFileSync(join(runDir, 'bundle.json'), JSON.stringify(valid, null, 2));
    writeFileSync(join(capturesDir, '01-checkout.png'), 'fake-png-bytes');
    writeFileSync(join(capturesDir, '02-unreferenced.png'), 'stray-bytes');

    const loaded = readLocalRun(tenant, 'verify-001');
    assert.equal(loaded.captures.length, 1);
    assert.equal(loaded.captures[0]!.filename, '01-checkout.png');
    assert.equal(bundleMatchesPublishHead(loaded.bundle, C1_SHA), null);
    assert.match(bundleMatchesPublishHead(loaded.bundle, 'e'.repeat(40)) ?? '', /not current head/);
    assert.match(formatRunVerificationSection(loaded.bundle), /Local behavioral verification \(`claimed`\)/);

    assert.throws(() => readLocalRun(tenant, '../identity-map.json'), /Invalid run ID/);
  });

  test('collect ingests a fieldstation-evidence/1 bundle into the PR ledger', async () => {
    const tenant = openTenant(join(dir, 'collect-tenant'), 'acme');
    const bundlePath = join(dir, 'collect-bundle.json');
    writeFileSync(bundlePath, JSON.stringify(sealEvidenceBundle(sampleBody(), sha256Hex, true)));

    const ROOT = 'GET /repos/acme/shop';
    const page1 = (p: string) => `${ROOT}/${p}${p.includes('?') ? '&' : '?'}per_page=100&page=1`;
    const responses = new Map<string, GitHubResponse>([
      [
        `${ROOT}/pulls/1`,
        {
          status: 200,
          body: {
            number: 1,
            state: 'open',
            merged: false,
            merge_commit_sha: null,
            merged_at: null,
            merged_by: null,
            created_at: '2026-12-18T09:00:00Z',
            user: { id: 101, login: 'alice', type: 'User' },
            head: { sha: C1_SHA },
            base: { sha: BASE_SHA },
            commits: 1,
            changed_files: 1,
            body: 'Checkout fix.',
          },
        },
      ],
      [page1('pulls/1/reviews'), { status: 200, body: [] }],
      [
        page1('pulls/1/commits'),
        {
          status: 200,
          body: [
            {
              sha: C1_SHA,
              commit: { message: 'Fix checkout', committer: { date: '2026-12-18T09:10:00Z' }, tree: { sha: TREE_SHA } },
              parents: [{ sha: MERGE_BASE_SHA }],
            },
          ],
        },
      ],
      [page1('pulls/1/files'), { status: 200, body: [{ filename: 'src/checkout/pay.ts', previous_filename: null }] }],
      [`${ROOT}/compare/${BASE_SHA}...${C1_SHA}?per_page=1`, { status: 200, body: { merge_base_commit: { sha: MERGE_BASE_SHA } } }],
      [page1(`commits/${C1_SHA}/check-runs?filter=all`), { status: 200, body: { check_runs: [] } }],
      [page1(`commits/${C1_SHA}/statuses`), { status: 200, body: [] }],
      [
        `${ROOT}/commits/${C1_SHA}`,
        {
          status: 200,
          body: {
            sha: C1_SHA,
            commit: { committer: { date: '2026-12-18T09:10:00Z' }, tree: { sha: TREE_SHA } },
            parents: [{ sha: MERGE_BASE_SHA }],
            files: [{ filename: 'src/checkout/pay.ts' }],
          },
        },
      ],
      [
        `${ROOT}/commits/${MERGE_BASE_SHA}`,
        {
          status: 200,
          body: {
            sha: MERGE_BASE_SHA,
            commit: { committer: { date: '2026-12-17T09:00:00Z' }, tree: { sha: TREE_SHA } },
            parents: [],
            files: [],
          },
        },
      ],
    ]);

    let n = 0;
    const fetchFn: Fetch = async (url) => {
      const key = `GET ${url.replace('https://api.github.com', '')}`;
      const r = responses.get(key) ?? { status: 404, body: { message: 'Not Found' } };
      return {
        status: r.status ?? 500,
        headers: { get: () => null },
        text: async () => (typeof r.body === 'string' ? r.body : JSON.stringify(r.body)),
      };
    };

    const result = await collect(
      { host: 'github.com', owner: 'acme', repo: 'shop', number: 1 },
      tenant,
      undefined,
      'test-token',
      { now: () => '2026-12-18T10:05:00Z', random: () => (++n).toString(16).padStart(12, '0'), fetchFn },
      false,
      true,
      [bundlePath],
    );
    assert.equal(result.ledger.outcome, 'created');
    assert.deepEqual(result.problems, []);
    const ledger = readLedgerFile(result.ledgerPath);
    assert.equal(ledger.errors.length, 0);
    const ev = ledger.entries.find(
      (e) => e.kind === 'evidence' && (e as { id?: string }).id === 'bundle-verify-001',
    ) as { run?: { source?: string }; outcome?: string; producer?: { identifiedBy?: string } } | undefined;
    assert.ok(ev, 'evidence bundle should be recorded in the PR ledger');
    assert.equal(ev.run?.source, 'evidence-bundle');
    assert.equal(ev.outcome, 'success');
    assert.equal(ev.producer?.identifiedBy, 'uploader');
  });

  test('enforces PII/secret rejection, withheld capture filtering, symlink containment, and duplicate/conflicting bundles', async () => {
    // 1. Rejects bundles containing @-mentions or emails on disk
    const piiPath = join(dir, 'pii-bundle.json');
    const badBundle = sealEvidenceBundle(
      sampleBody({
        risk_and_scope: {
          depth: 'standard',
          tier: 'standard',
          matched_areas: [{ name: 'Owned by @alice', risk: 'standard' }],
          skipped_reason: null,
        },
      }),
      sha256Hex,
      true,
    );
    writeFileSync(piiPath, JSON.stringify(badBundle));
    assert.throws(() => readEvidenceBundleFile(piiPath), /@mentions|email|secret|PII/i);

    // 2. readLocalRun excludes withheld PNG captures listed in replay.json
    const tenantRoot = join(dir, 'withheld-tenant');
    const runDir = join(tenantRoot, 'runs', 'verify-withheld');
    mkdirSync(join(runDir, 'captures'), { recursive: true });
    const cleanPng = 'clean-png-bytes';
    const secretPng = 'secret-png-bytes';
    const cleanHash = sha256Hex(cleanPng);
    const secretHash = sha256Hex(secretPng);
    const okBundle = sealEvidenceBundle(
      sampleBody({
        run: { ...sampleBody().run, id: 'verify-withheld' },
        checks: [
          {
            ...sampleBody().checks[0]!,
            evidence_hashes: [cleanHash],
          },
        ],
      }),
      sha256Hex,
      true,
    );
    writeFileSync(join(runDir, 'bundle.json'), JSON.stringify(okBundle));
    writeFileSync(join(runDir, 'captures', '01-clean.png'), cleanPng);
    writeFileSync(join(runDir, 'captures', '02-secret.png'), secretPng);
    writeFileSync(
      join(runDir, 'replay.json'),
      JSON.stringify({
        schema: 'fieldstation-replay/1',
        run_id: 'verify-withheld',
        frames: [
          { seq: 1, action: 'screenshot', capture_sha256: cleanHash, withheld_reason: null },
          { seq: 2, action: 'screenshot', capture_sha256: secretHash, withheld_reason: 'page displays a session or credential secret' },
        ],
      }),
    );
    const localTenant = openTenant(tenantRoot, 'acme');
    const localRun = readLocalRun(localTenant, 'verify-withheld');
    assert.equal(localRun.captures.length, 1);
    assert.ok(localRun.captures[0]!.filePath.endsWith('01-clean.png'));

    // 3. Symlinked bundle.json escaping runDir is rejected
    const outsideBundle = join(dir, 'outside-bundle.json');
    writeFileSync(outsideBundle, JSON.stringify(okBundle));
    const symRunDir = join(tenantRoot, 'runs', 'verify-symlink');
    mkdirSync(symRunDir, { recursive: true });
    symlinkSync(outsideBundle, join(symRunDir, 'bundle.json'));
    assert.throws(() => readLocalRun(localTenant, 'verify-symlink'), /escapes run directory/);

    // Escaping replay.json symlink must also fail closed (never silently skip withheld hashes)
    const outsideReplay = join(dir, 'outside-replay.json');
    writeFileSync(outsideReplay, JSON.stringify({ frames: [] }));
    const symReplayDir = join(tenantRoot, 'runs', 'verify-withheld');
    rmSync(join(symReplayDir, 'replay.json'));
    symlinkSync(outsideReplay, join(symReplayDir, 'replay.json'));
    assert.throws(() => readLocalRun(localTenant, 'verify-withheld'), /escapes run directory/);

    // 4. bundleMatchesPublishHead rejects unserved, changed, and head_sha mismatches
    const changed = sealEvidenceBundle(
      sampleBody({
        change: { ...sampleBody().change, build_state: 'changed', pr_head_served: false },
        run: { ...sampleBody().run, change_verified: false },
      }),
      sha256Hex,
      true,
    );
    assert.ok(bundleMatchesPublishHead(changed, C1_SHA) !== null);
    const unverified = sealEvidenceBundle(
      sampleBody({
        change: { ...sampleBody().change, build_state: 'unverified', pr_head_served: false },
        run: { ...sampleBody().run, change_verified: false },
      }),
      sha256Hex,
      true,
    );
    assert.ok(bundleMatchesPublishHead(unverified, C1_SHA) !== null);

    // 5. formatRunVerificationSection derives verdict from gradeEvidenceBundle (limits / confirmed fix)
    const limited = sealEvidenceBundle(
      sampleBody({
        run: { ...sampleBody().run, change_verified: false },
        limits: [{ id: 'lim-1', summary_hash: sha256Hex('Blocked by MFA') }],
      }),
      sha256Hex,
      true,
    );
    assert.match(formatRunVerificationSection(limited), /Not fully verified/);

    const failed = sealEvidenceBundle(
      sampleBody({
        run: { ...sampleBody().run, change_verified: false },
        findings: [
          {
            id: 'fnd-1',
            title_hash: sha256Hex('Broken cart'),
            check_id: 'chk-1',
            basis: 'seen',
            withdrawn_by_agent: false,
            evidence_hashes: [sha256Hex('fake-png-bytes')],
            retests: [],
            human_decision: {
              validity: 'confirmed',
              dismissal_reason: null,
              severity: 'high',
              plan: 'fix',
              decided_by_actor: 'act-reviewer',
              decided_at: '2026-12-18T10:02:00Z',
            },
          },
        ],
      }),
      sha256Hex,
      true,
    );
    assert.match(formatRunVerificationSection(failed), /Failure reported/);

    // 6. collect rejects conflicting bundles with the same run ID
    const tenant = openTenant(join(dir, 'conflict-tenant'), 'acme');
    const b1Path = join(dir, 'conflict-1.json');
    const b2Path = join(dir, 'conflict-2.json');
    writeFileSync(b1Path, JSON.stringify(sealEvidenceBundle(sampleBody(), sha256Hex, true)));
    writeFileSync(
      b2Path,
      JSON.stringify(
        sealEvidenceBundle(
          sampleBody({ exported_at: '2026-12-18T10:09:00Z' }),
          sha256Hex,
          true,
        ),
      ),
    );
    const noopFetch: Fetch = async () => ({ status: 404, headers: { get: () => null }, text: async () => '{}' });
    const conflictRes = await collect(
      { host: 'github.com', owner: 'acme', repo: 'shop', number: 1 },
      tenant,
      undefined,
      'tok',
      { now: () => '2026-12-18T10:05:00Z', random: () => '000000000001', fetchFn: noopFetch },
      false,
      true,
      [b1Path, b2Path],
    );
    assert.equal(conflictRes.ledger.outcome, 'refused');
    assert.ok(conflictRes.problems.some((p) => /conflicting evidence bundles share run ID/i.test(p)));
  });

  test('resolveBundlePaths expands single files and bundle directories deterministically and rejects escapes or empty dirs', () => {
    const bundleRoot = join(dir, 'bundle-dir-test');
    const runB = join(bundleRoot, 'run-b');
    const runA = join(bundleRoot, 'run-a');
    mkdirSync(runB, { recursive: true });
    mkdirSync(runA, { recursive: true });
    const bundleA = join(runA, 'bundle.json');
    const bundleB = join(runB, 'bundle.json');
    writeFileSync(bundleA, JSON.stringify(sealEvidenceBundle(sampleBody({ run: { ...sampleBody().run, id: 'run-a' } }), sha256Hex, true)));
    writeFileSync(bundleB, JSON.stringify(sealEvidenceBundle(sampleBody({ run: { ...sampleBody().run, id: 'run-b' } }), sha256Hex, true)));
    // Sibling signature/notes/replay files must not be misread as bundles
    writeFileSync(join(runA, 'bundle.sig.json'), '{}');
    writeFileSync(join(runA, 'notes.json'), '{}');
    writeFileSync(join(bundleRoot, 'replay.json'), '{}');

    // Deterministic sorted expansion of `<dir>/<run-id>/bundle.json`
    const expanded = resolveBundlePaths(['bundle-dir-test'], dir);
    assert.equal(expanded.length, 2);
    assert.ok(expanded[0]!.endsWith(join('run-a', 'bundle.json')));
    assert.ok(expanded[1]!.endsWith(join('run-b', 'bundle.json')));

    // Single file + direct `<dir>/bundle.json` deduplication
    const directDir = join(dir, 'direct-bundle-dir');
    mkdirSync(directDir, { recursive: true });
    const directFile = join(directDir, 'bundle.json');
    writeFileSync(directFile, JSON.stringify(sealEvidenceBundle(sampleBody(), sha256Hex, true)));
    const deduped = resolveBundlePaths([directFile, directDir], dir);
    assert.equal(deduped.length, 1);

    // Empty directory fails closed
    const emptyDir = join(dir, 'empty-bundle-dir');
    mkdirSync(emptyDir, { recursive: true });
    writeFileSync(join(emptyDir, 'notes.json'), '{}');
    assert.throws(() => resolveBundlePaths([emptyDir], dir), /No bundle\.json files found/);

    // Empty string fails closed (never scans cwd)
    assert.throws(() => resolveBundlePaths([''], dir), /must not be empty/);

    // Missing path fails closed
    assert.throws(() => resolveBundlePaths([join(dir, 'does-not-exist')], dir), /Evidence bundle path not found/);

    // Broken symlink fails closed with a clear message
    const brokenDir = join(dir, 'broken-symlink-dir');
    mkdirSync(brokenDir, { recursive: true });
    symlinkSync(join(dir, 'nonexistent-target.json'), join(brokenDir, 'bundle.json'));
    assert.throws(() => resolveBundlePaths([brokenDir], dir), /broken symlink/);

    // Symlink escaping the bundle directory fails closed (direct file and nested dir)
    const outsideFile = join(dir, 'outside-secret.json');
    writeFileSync(outsideFile, '{}');
    const escapeDir = join(dir, 'escape-bundle-dir');
    mkdirSync(escapeDir, { recursive: true });
    symlinkSync(outsideFile, join(escapeDir, 'bundle.json'));
    assert.throws(() => resolveBundlePaths([escapeDir], dir), /escapes bundle directory/);

    const outsideSub = join(dir, 'outside-subdir');
    mkdirSync(outsideSub, { recursive: true });
    writeFileSync(join(outsideSub, 'bundle.json'), '{}');
    const escapeSubDir = join(dir, 'escape-subdir-bundle');
    mkdirSync(escapeSubDir, { recursive: true });
    symlinkSync(outsideSub, join(escapeSubDir, 'run-escape'), process.platform === 'win32' ? 'junction' : undefined);
    assert.throws(() => resolveBundlePaths([escapeSubDir], dir), /escapes bundle directory/);
  });

  test('packages/github never imports @fieldstationsh/verifier (AGENTS.md DAG)', () => {
    const srcDir = new URL('../src/', import.meta.url);
    const files = readdirSync(srcDir, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.ts'));
    const importVerifier = /(?:from|import\s*\()\s*["'](?:@fieldstationsh\/verifier|[^"']*packages\/verifier)/;
    const offenders = files.filter((f) => importVerifier.test(readFileSync(new URL(f, srcDir), 'utf8')));
    assert.deepEqual(offenders, []);
  });
});
