import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import {
  PreviewUrlDiscoveryError,
  apiRoot,
  discoverPreviewUrl,
  matchesAllowedPreviewHost,
  parseFieldstationConfig,
  validatePreviewHostPattern,
  type Fetch,
  type GitHubResponse,
} from '../src/index.ts';

const CHANGE = { host: 'github.com', owner: 'acme', repo: 'shop', number: 42 } as const;
const HEAD_SHA = 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2';
const OLD_SHA = '0000000000000000000000000000000000000001';

function makeFetch(map: Map<string, GitHubResponse>): Fetch {
  return async (url) => {
    const key = `GET ${url.replace(apiRoot, '')}`;
    const r = map.get(key) ?? { status: 404, body: { message: 'Not Found' } };
    return {
      status: r.status ?? 500,
      headers: { get: () => null },
      text: async () => (typeof r.body === 'string' ? r.body : JSON.stringify(r.body)),
    };
  };
}

describe('SHA-bound preview URL auto-discovery (#40)', () => {
  test('validatePreviewHostPattern and matchesAllowedPreviewHost enforce explicit remote hosts and >=2-label wildcard suffixes', () => {
    assert.equal(validatePreviewHostPattern('*.VERCEL.APP'), '*.vercel.app');
    assert.equal(validatePreviewHostPattern('*.pages.dev'), '*.pages.dev');
    assert.equal(validatePreviewHostPattern('*.preview.example.com'), '*.preview.example.com');
    assert.equal(validatePreviewHostPattern('staging.example.com'), 'staging.example.com');
    assert.equal(validatePreviewHostPattern('10.20.30.40'), '10.20.30.40');

    // Over-broad, loopback/IMDS, leading-zero IPv4, numeric TLD, or malformed patterns are rejected
    for (const bad of [
      '',
      '*',
      '*.*',
      '*.com',
      '*.app',
      'a.*.example.com',
      '*vercel.app',
      'https://*.vercel.app',
      '*.vercel.app/path',
      '*.vercel.app:443',
      'user@staging.example.com',
      'staging.example.com.',
      '*.1.2',
      'foo.123',
      'localhost',
      'sub.localhost',
      '*.foo.localhost',
      '127.0.0.1',
      '0.0.0.0',
      '169.254.169.254',
      '01.2.3.4',
    ]) {
      assert.equal(validatePreviewHostPattern(bad), null, `expected ${JSON.stringify(bad)} to be rejected`);
    }

    assert.equal(matchesAllowedPreviewHost('my-app-pr-42.vercel.app', ['*.vercel.app']), true);
    assert.equal(matchesAllowedPreviewHost('sub.my-app.vercel.app', ['*.vercel.app']), true);
    assert.equal(matchesAllowedPreviewHost('vercel.app', ['*.vercel.app']), false);
    assert.equal(matchesAllowedPreviewHost('evilvercel.app', ['*.vercel.app']), false);
    assert.equal(matchesAllowedPreviewHost('staging.example.com', ['staging.example.com']), true);
    assert.equal(matchesAllowedPreviewHost('other.example.com', ['staging.example.com']), false);

    // `.fieldstation.json` validates profile `allowedPreviewHosts` and `environment`
    const cfg = parseFieldstationConfig({
      version: '1',
      profiles: {
        preview: {
          origin: 'https://staging.example.com',
          allowedPreviewHosts: ['*.vercel.app', '*.pages.dev'],
          environment: 'Preview',
        },
      },
    });
    assert.deepEqual(cfg.profiles?.preview?.allowedPreviewHosts, ['*.vercel.app', '*.pages.dev']);
    assert.equal(cfg.profiles?.preview?.environment, 'Preview');

    assert.throws(
      () =>
        parseFieldstationConfig({
          version: '1',
          profiles: {
            bad: {
              origin: 'https://staging.example.com',
              allowedPreviewHosts: ['*'],
            },
          },
        }),
      /invalid host pattern/,
    );
    // Secret or PII in invalid host pattern is redacted rather than echoed raw
    assert.throws(
      () =>
        parseFieldstationConfig({
          version: '1',
          profiles: {
            bad: {
              origin: 'https://staging.example.com',
              allowedPreviewHosts: ['alice@example.com'],
            },
          },
        }),
      (e: unknown) =>
        e instanceof Error && e.message.includes('<redacted>') && !e.message.includes('alice@example.com'),
    );
  });

  test('discovers SHA-bound GitHub Deployment environment_url, ignores inactive/stale deployments, and disambiguates by environment', async () => {
    const responses = new Map<string, GitHubResponse>([
      ['GET /repos/acme/shop/pulls/42', { status: 200, body: { head: { sha: HEAD_SHA } } }],
      [
        `GET /repos/acme/shop/deployments?sha=${HEAD_SHA}&per_page=100`,
        {
          status: 200,
          body: [
            // Stale SHA must be ignored even if API returned it
            { id: 100, sha: OLD_SHA, environment: 'Preview', created_at: '2026-12-29T10:05:00Z' },
            // Inactive deployment (latest status is inactive) must be ignored
            { id: 101, sha: HEAD_SHA, environment: 'Preview', created_at: '2026-12-29T10:01:00Z' },
            // Active Vercel Preview deployment
            { id: 102, sha: HEAD_SHA, environment: 'Preview', created_at: '2026-12-29T10:02:00Z' },
            // Active Staging deployment (used to test ambiguity + --environment disambiguation)
            { id: 103, sha: HEAD_SHA, environment: 'Staging', created_at: '2026-12-29T10:03:00Z' },
          ],
        },
      ],
      [
        'GET /repos/acme/shop/deployments/101/statuses?per_page=100',
        {
          status: 200,
          body: [
            { id: 2, state: 'inactive', environment_url: 'https://old.vercel.app', created_at: '2026-12-29T10:02:00Z' },
            { id: 1, state: 'success', environment_url: 'https://old.vercel.app', created_at: '2026-12-29T10:01:30Z' },
          ],
        },
      ],
      [
        'GET /repos/acme/shop/deployments/102/statuses?per_page=100',
        {
          status: 200,
          body: [
            {
              id: 3,
              state: 'success',
              environment_url: 'https://shop-pr-42.vercel.app',
              created_at: '2026-12-29T10:02:30Z',
            },
          ],
        },
      ],
      [
        'GET /repos/acme/shop/deployments/103/statuses?per_page=100',
        {
          status: 200,
          body: [
            {
              id: 4,
              state: 'success',
              environment_url: 'https://staging.example.com',
              created_at: '2026-12-29T10:03:30Z',
            },
          ],
        },
      ],
    ]);

    const fetchFn = makeFetch(responses);

    // Both Preview and Staging match allowedHosts -> fails closed as ambiguous
    await assert.rejects(
      () =>
        discoverPreviewUrl({
          change: CHANGE,
          allowedHosts: ['*.vercel.app', 'staging.example.com'],
          token: 'tok',
          fetchFn,
        }),
      (e: unknown) =>
        e instanceof PreviewUrlDiscoveryError &&
        e.code === 'ambiguous' &&
        e.candidates.length === 2 &&
        e.message.includes('shop-pr-42.vercel.app') &&
        e.message.includes('staging.example.com'),
    );

    // Filtering by `--environment preview` (case-insensitive) resolves unambiguously with matchedByWildcard=true
    const resolved = await discoverPreviewUrl({
      change: CHANGE,
      allowedHosts: ['*.vercel.app', 'staging.example.com'],
      environment: 'preview',
      token: 'tok',
      fetchFn,
    });
    assert.equal(resolved.url, 'https://shop-pr-42.vercel.app/');
    assert.equal(resolved.origin, 'https://shop-pr-42.vercel.app');
    assert.equal(resolved.headSha, HEAD_SHA);
    assert.equal(resolved.source, 'deployment');
    assert.equal(resolved.environment, 'Preview');
    assert.equal(resolved.matchedByWildcard, true);

    // Exact host match reports matchedByWildcard=false
    const resolvedExact = await discoverPreviewUrl({
      change: CHANGE,
      allowedHosts: ['*.vercel.app', 'staging.example.com'],
      environment: 'staging',
      token: 'tok',
      fetchFn,
    });
    assert.equal(resolvedExact.origin, 'https://staging.example.com');
    assert.equal(resolvedExact.matchedByWildcard, false);
  });

  test('falls back to allowlisted head-SHA check runs / commit statuses and rejects HTTP, non-default ports, secrets, PII, and superseded re-runs', async () => {
    const responses = new Map<string, GitHubResponse>([
      [`GET /repos/acme/shop/deployments?sha=${HEAD_SHA}&per_page=100`, { status: 200, body: [] }],
      [
        `GET /repos/acme/shop/commits/${HEAD_SHA}/statuses?per_page=100`,
        {
          status: 200,
          body: [
            // GitHub log URL ignored even if successful
            {
              id: 1,
              context: 'ci/unit',
              state: 'success',
              target_url: 'https://github.com/acme/shop/actions/runs/999',
              created_at: '2026-12-29T10:00:00Z',
            },
            // Plaintext HTTP downgrade rejected
            {
              id: 2,
              context: 'bad/http',
              state: 'success',
              target_url: 'http://insecure.pages.dev',
              created_at: '2026-12-29T10:00:30Z',
            },
            // Non-default port rejected
            {
              id: 3,
              context: 'bad/port',
              state: 'success',
              target_url: 'https://weirdport.pages.dev:8443',
              created_at: '2026-12-29T10:00:45Z',
            },
            // Unsafe embedded credentials URL rejected and never echoed
            {
              id: 4,
              context: 'bad/creds',
              state: 'success',
              target_url: 'https://user:SuperSecretPass@evil.pages.dev',
              created_at: '2026-12-29T10:01:00Z',
            },
            // Unsafe Vercel bypass query token rejected and never echoed
            {
              id: 5,
              context: 'bad/bypass',
              state: 'success',
              target_url: 'https://preview.pages.dev/?x-vercel-protection-bypass=secret_bypass_12345',
              created_at: '2026-12-29T10:02:00Z',
            },
            // PII (@mention) in URL rejected and never echoed
            {
              id: 6,
              context: 'bad/pii',
              state: 'success',
              target_url: 'https://preview.pages.dev/@alice-handle',
              created_at: '2026-12-29T10:02:30Z',
            },
          ],
        },
      ],
      [
        `GET /repos/acme/shop/commits/${HEAD_SHA}/check-runs?filter=latest&per_page=100`,
        {
          status: 200,
          body: {
            check_runs: [
              // Stale head_sha ignored
              {
                id: 10,
                name: 'Cloudflare Pages',
                head_sha: OLD_SHA,
                status: 'completed',
                conclusion: 'success',
                completed_at: '2026-12-29T10:00:00Z',
                details_url: 'https://stale.shop.pages.dev',
              },
              // Superseded check-run: older attempt succeeded, newer attempt failed -> must NOT select older attempt!
              {
                id: 11,
                name: 'Flaky Preview',
                head_sha: HEAD_SHA,
                status: 'completed',
                conclusion: 'success',
                completed_at: '2026-12-29T10:01:00Z',
                details_url: 'https://superseded.shop.pages.dev',
              },
              {
                id: 12,
                name: 'Flaky Preview',
                head_sha: HEAD_SHA,
                status: 'completed',
                conclusion: 'failure',
                completed_at: '2026-12-29T10:03:00Z',
                details_url: 'https://failed-rerun.shop.pages.dev',
              },
              // Unallowlisted host rejected cleanly
              {
                id: 13,
                name: 'Random SaaS',
                head_sha: HEAD_SHA,
                status: 'completed',
                conclusion: 'success',
                completed_at: '2026-12-29T10:02:00Z',
                details_url: 'https://untrusted.attacker.test',
              },
              // Valid allowlisted Cloudflare Pages preview on exact HEAD_SHA (with ANSI/control chars in name sanitized)
              {
                id: 14,
                name: 'Cloudflare \x1b[31mPages\x1b[0m\n',
                head_sha: HEAD_SHA,
                status: 'completed',
                conclusion: 'success',
                completed_at: '2026-12-29T10:04:00Z',
                details_url: 'https://abc123.shop.pages.dev',
              },
            ],
          },
        },
      ],
    ]);

    const discovered = await discoverPreviewUrl({
      change: CHANGE,
      headSha: HEAD_SHA,
      allowedHosts: ['*.pages.dev'],
      token: 'tok',
      fetchFn: makeFetch(responses),
    });
    assert.equal(discovered.url, 'https://abc123.shop.pages.dev/');
    assert.equal(discovered.source, 'check-run');
    assert.equal(discovered.label, 'Cloudflare Pages');

    // When allowedHosts does not include *.pages.dev, fails closed with sanitized hint (never leaking secrets or PII)
    await assert.rejects(
      () =>
        discoverPreviewUrl({
          change: CHANGE,
          headSha: HEAD_SHA,
          allowedHosts: ['*.vercel.app'],
          token: 'tok',
          fetchFn: makeFetch(responses),
        }),
      (e: unknown) =>
        e instanceof PreviewUrlDiscoveryError &&
        e.code === 'not-found' &&
        e.message.includes('https://abc123.shop.pages.dev') &&
        !e.message.includes('SuperSecretPass') &&
        !e.message.includes('secret_bypass_12345') &&
        !e.message.includes('@alice-handle'),
    );
  });

  test('propagates transient GitHub API errors on fallback endpoints and validates inputs cleanly', async () => {
    // Control chars in --environment rejected before trim
    await assert.rejects(
      () =>
        discoverPreviewUrl({
          change: CHANGE,
          headSha: HEAD_SHA,
          allowedHosts: ['*.vercel.app'],
          environment: 'Preview\n',
          token: 'tok',
          fetchFn: makeFetch(new Map()),
        }),
      (e: unknown) => e instanceof PreviewUrlDiscoveryError && e.code === 'invalid-config',
    );

    // Invalid PR number rejected
    await assert.rejects(
      () =>
        discoverPreviewUrl({
          change: { host: 'github.com', owner: 'acme', repo: 'shop', number: 0 },
          headSha: HEAD_SHA,
          allowedHosts: ['*.vercel.app'],
          token: 'tok',
          fetchFn: makeFetch(new Map()),
        }),
      (e: unknown) => e instanceof PreviewUrlDiscoveryError && e.code === 'invalid-config',
    );

    // HTTP 500 on fallback /check-runs propagates as github-error (not not-found)
    const errResponses = new Map<string, GitHubResponse>([
      [`GET /repos/acme/shop/deployments?sha=${HEAD_SHA}&per_page=100`, { status: 200, body: [] }],
      [`GET /repos/acme/shop/commits/${HEAD_SHA}/statuses?per_page=100`, { status: 200, body: [] }],
      [
        `GET /repos/acme/shop/commits/${HEAD_SHA}/check-runs?filter=latest&per_page=100`,
        { status: 500, body: { message: 'Internal Server Error' } },
      ],
    ]);
    await assert.rejects(
      () =>
        discoverPreviewUrl({
          change: CHANGE,
          headSha: HEAD_SHA,
          allowedHosts: ['*.pages.dev'],
          token: 'tok',
          fetchFn: makeFetch(errResponses),
        }),
      (e: unknown) => e instanceof PreviewUrlDiscoveryError && e.code === 'github-error',
    );
  });
});
