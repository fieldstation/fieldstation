import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { describe, test } from 'node:test';

import { parsePrRef, resolveGitHubToken } from '../src/github-auth.ts';
import { diffMediaType } from '../src/github-mapping.ts';
import { RateLimited, sendGet, type Fetch } from '../src/github-request.ts';

type Call = { url: string; init: Parameters<Fetch>[1] };
const fake = (status: number, body: string, headers: Record<string, string> = {}) => {
  const calls: Call[] = [];
  const fetchFn: Fetch = async (url, init) => {
    calls.push({ url, init });
    return { status, headers: { get: (n: string) => headers[n.toLowerCase()] ?? null }, text: async () => body };
  };
  return { calls, fetchFn };
};
const SHA_A = 'a'.repeat(40);
const SHA_B = 'b'.repeat(40);

describe('only GET is sent', () => {
  for (const request of [
    'POST /repos/o/r/pulls/1',
    'PATCH /repos/o/r/pulls/1',
    'DELETE /repos/o/r/pulls/1',
    'PUT /repos/o/r/pulls/1/merge',
    'get /repos/o/r/pulls/1',
    'GET  /repos/o/r',
    'GET https://evil.example/x',
    'GET /repos/o/r\n',
    'POST /graphql',
    '/repos/o/r/pulls/1',
  ]) {
    test(`refuses ${JSON.stringify(request)} before any network call`, async () => {
      const { calls, fetchFn } = fake(200, '{}');
      await assert.rejects(sendGet(request, 'token', fetchFn), /sends only GET/);
      assert.equal(calls.length, 0);
    });
  }

  test('a GET goes to the API with method GET, the token, and no redirect following', async () => {
    const { calls, fetchFn } = fake(200, '{"number":1}');
    assert.deepEqual(await sendGet('GET /repos/o/r/pulls/1', 'tok', fetchFn), { status: 200, body: { number: 1 } });
    assert.equal(calls.length, 1);
    assert.equal(calls[0]!.url, 'https://api.github.com/repos/o/r/pulls/1');
    assert.equal(calls[0]!.init.method, 'GET');
    assert.equal(calls[0]!.init.redirect, 'manual');
    assert.equal(calls[0]!.init.headers.Authorization, 'Bearer tok');
    assert.equal(calls[0]!.init.headers.Accept, 'application/vnd.github+json');
  });

  test('refuses to send without a token', async () => {
    const { calls, fetchFn } = fake(200, '{}');
    await assert.rejects(sendGet('GET /repos/o/r/pulls/1', '', fetchFn), /without a token/);
    assert.equal(calls.length, 0);
  });
});

describe('responses', () => {
  test('a diff request is sent with the diff media type, and its body is the text', async () => {
    const { calls, fetchFn } = fake(200, 'diff --git a/x b/x\n');
    assert.deepEqual(await sendGet(`GET /repos/o/r/compare/${SHA_A}...${SHA_B}`, 't', fetchFn), {
      status: 200,
      body: 'diff --git a/x b/x\n',
    });
    assert.equal(calls[0]!.init.headers.Accept, diffMediaType);
  });

  test('the merge base read is JSON, not a diff', async () => {
    const { calls, fetchFn } = fake(200, '{}');
    await sendGet(`GET /repos/o/r/compare/${SHA_A}...${SHA_B}?per_page=1`, 't', fetchFn);
    assert.equal(calls[0]!.init.headers.Accept, 'application/vnd.github+json');
  });

  test('a failure keeps its status and body; an empty body is null; text that is not JSON stays text', async () => {
    assert.deepEqual(await sendGet('GET /repos/o/r/pulls/1', 't', fake(404, '{"message":"Not Found"}').fetchFn), {
      status: 404,
      body: { message: 'Not Found' },
    });
    assert.deepEqual(await sendGet('GET /repos/o/r/pulls/1', 't', fake(204, '').fetchFn), { status: 204, body: null });
    assert.deepEqual(await sendGet('GET /repos/o/r/pulls/1', 't', fake(200, '<html>').fetchFn), { status: 200, body: '<html>' });
  });

  test('a redirect is the response it is, not followed', async () => {
    assert.deepEqual(await sendGet('GET /repos/o/r/pulls/1', 't', fake(301, '{"url":"x"}').fetchFn), {
      status: 301,
      body: { url: 'x' },
    });
  });

  test('no response gives status null', async () => {
    const fetchFn: Fetch = async () => {
      throw new TypeError('fetch failed');
    };
    assert.deepEqual(await sendGet('GET /repos/o/r/pulls/1', 't', fetchFn), { status: null, body: null });
  });

  test('a rate limit stops the run rather than reading as forbidden', async () => {
    await assert.rejects(
      sendGet('GET /repos/o/r/pulls/1', 't', fake(403, '{}', { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1760000000' }).fetchFn),
      (e: unknown) => e instanceof RateLimited && e.status === 403 && /2025-10-09T08:53:20.000Z/.test(e.message),
    );
    await assert.rejects(sendGet('GET /repos/o/r/pulls/1', 't', fake(403, '{}', { 'retry-after': '60' }).fetchFn), RateLimited);
    await assert.rejects(sendGet('GET /repos/o/r/pulls/1', 't', fake(429, '{}').fetchFn), RateLimited);
  });

  test('a 403 that is not a rate limit is a response', async () => {
    assert.deepEqual(
      await sendGet('GET /repos/o/r/pulls/1', 't', fake(403, '{"message":"Resource not accessible"}', { 'x-ratelimit-remaining': '4999' }).fetchFn),
      { status: 403, body: { message: 'Resource not accessible' } },
    );
  });
});

describe('token resolution and PR reference parsing', () => {
  test('prefers GITHUB_TOKEN over gh auth token', () => {
    let called = false;
    const token = resolveGitHubToken({ GITHUB_TOKEN: '  ghp_envtoken  ' }, () => {
      called = true;
      return 'ghp_cli';
    });
    assert.equal(token, 'ghp_envtoken');
    assert.equal(called, false);
  });

  test('falls back to gh auth token when GITHUB_TOKEN is unset or blank', () => {
    assert.equal(resolveGitHubToken({}, () => 'gho_from_gh\n'), 'gho_from_gh');
    assert.equal(resolveGitHubToken({ GITHUB_TOKEN: '   ' }, () => 'gho_from_gh\n'), 'gho_from_gh');
  });

  test('throws a clear error when neither GITHUB_TOKEN nor gh auth token yields a token', () => {
    assert.throws(
      () =>
        resolveGitHubToken({}, () => {
          throw new Error('gh not logged in');
        }),
      /Set GITHUB_TOKEN or authenticate with `gh auth login`/,
    );
  });

  test('parsePrRef parses valid references and rejects traversal or invalid syntax', () => {
    assert.deepEqual(parsePrRef('acme/shop#42'), { host: 'github.com', owner: 'acme', repo: 'shop', number: 42 });
    for (const bad of ['', 'acme/shop', 'acme/shop#0', '../shop#1', 'acme/..#1', 'a/b/c#1', 'acme/shop#-1']) {
      assert.throws(() => parsePrRef(bad), /Invalid PR reference/, bad);
    }
  });
});

describe('packages/github dependency and network boundaries', () => {
  const srcDir = new URL('../src/', import.meta.url);
  const srcFiles = readdirSync(srcDir, { recursive: true, encoding: 'utf8' }).filter((f) => /\.[cm]?[jt]sx?$/.test(f));

  test('package.json depends only on @fieldstationsh/core (zero verifier or external deps)', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
      dependencies?: Record<string, string>;
    };
    assert.deepEqual(Object.keys(pkg.dependencies ?? {}), ['@fieldstationsh/core']);
  });

  test('no source file imports packages/verifier or @fieldstationsh/verifier', () => {
    const offenders = srcFiles.filter((f) => {
      const content = readFileSync(new URL(f, srcDir), 'utf8');
      return /@fieldstationsh\/verifier|packages\/verifier|\/verifier\b/.test(content);
    });
    assert.deepEqual(offenders, []);
  });

  test('only github-request.ts and publish.ts send HTTP requests; collector/act stay strictly read-only GET', () => {
    const httpNetwork = [
      /\bfetch\b/,
      /['"`](?:node:)?(?:https?|http2|net|tls|dgram)['"`]/,
      /\brequire\s*\(|\bcreateRequire\b/,
      /\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b/,
    ];
    const childProc = [/['"`](?:node:)?child_process['"`]/];
    assert.ok(srcFiles.includes('github-request.ts'));
    assert.ok(srcFiles.includes('publish.ts'));
    assert.ok(srcFiles.includes('github-auth.ts'));
    assert.ok(srcFiles.includes('artifacts.ts'));
    assert.ok(srcFiles.includes('ssh-signing.ts'));

    const httpAllowed = new Set(['github-request.ts', 'publish.ts']);
    const procAllowed = new Set(['github-auth.ts', 'artifacts.ts', 'ssh-signing.ts']);
    const httpOffenders = srcFiles.filter((f) => !httpAllowed.has(f) && httpNetwork.some((p) => p.test(readFileSync(new URL(f, srcDir), 'utf8'))));
    const procOffenders = srcFiles.filter((f) => !procAllowed.has(f) && childProc.some((p) => p.test(readFileSync(new URL(f, srcDir), 'utf8'))));
    assert.deepEqual(httpOffenders, []);
    assert.deepEqual(procOffenders, []);

    // Collection and operator ledger paths never import write publishers.
    for (const readOnlyFile of ['collect.ts', 'act.ts', 'github-request.ts', 'github-mapping.ts']) {
      const content = readFileSync(new URL(readOnlyFile, srcDir), 'utf8');
      assert.equal(/from ['"]\.\/(?:publish|artifacts)\.ts['"]/.test(content), false, `${readOnlyFile} must stay read-only`);
    }
  });
});
