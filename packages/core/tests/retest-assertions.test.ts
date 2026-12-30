import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import {
  evaluateRetestAssertions,
  evaluateRetestOutcome,
  matchesExpectedUrl,
  validateExpectUrlPattern,
} from '../src/index.ts';

const C1 = 'a'.repeat(40);
const C2 = 'b'.repeat(40);

describe('pure deterministic retest assertions (#41)', () => {
  test('validateExpectUrlPattern and matchesExpectedUrl enforce segment boundaries and safe URL patterns', () => {
    assert.equal(validateExpectUrlPattern('/dashboard'), '/dashboard');
    assert.equal(validateExpectUrlPattern('/dashboard/'), '/dashboard');
    assert.equal(validateExpectUrlPattern('/'), '/');
    assert.equal(validateExpectUrlPattern('https://STAGING.Example.com:443/orders/'), 'https://staging.example.com/orders');
    assert.equal(validateExpectUrlPattern('http://localhost:5173/checkout/'), 'http://localhost:5173/checkout');
    assert.equal(validateExpectUrlPattern('https://staging.example.com'), 'https://staging.example.com');

    for (const bad of [
      '',
      'dashboard',
      '//evil.com/dashboard',
      '/../admin',
      '/orders/./1',
      '/orders?token=abc',
      '/orders#frag',
      'javascript:alert(1)',
      'https://user:pass@staging.example.com/app',
      'https://staging.example.com/app?foo=bar',
      'https://staging.example.com:99999/app',
      'https://staging.example.com:/app',
      'https://[not-ipv6]/app',
      'https://staging.example.com\\app',
      '/a\\..\\b',
      '/%2e%2e/admin',
      '/%2E/admin',
      '/path with spaces',
      '/path\nnewline',
    ]) {
      assert.equal(validateExpectUrlPattern(bad), null, `expected ${JSON.stringify(bad)} to be rejected`);
    }

    // Segment-boundary path-prefix matching
    assert.equal(matchesExpectedUrl('https://staging.example.com/dashboard', '/dashboard'), true);
    assert.equal(matchesExpectedUrl('https://staging.example.com/dashboard/', '/dashboard'), true);
    assert.equal(matchesExpectedUrl('https://staging.example.com/dashboard/settings?tab=1#top', '/dashboard'), true);
    assert.equal(matchesExpectedUrl('https://staging.example.com/dashboard-evil', '/dashboard'), false);
    assert.equal(matchesExpectedUrl('https://staging.example.com/dashboard2', '/dashboard'), false);
    assert.equal(matchesExpectedUrl('https://staging.example.com/other', '/'), true);

    // Full URL matching enforces exact normalized origin + segment-boundary path
    assert.equal(matchesExpectedUrl('https://staging.example.com/orders/42', 'https://staging.example.com/orders'), true);
    assert.equal(matchesExpectedUrl('https://staging.example.com:443/orders/42', 'https://staging.example.com/orders'), true);
    assert.equal(matchesExpectedUrl('https://other.example.com/orders/42', 'https://staging.example.com/orders'), false);
    assert.equal(matchesExpectedUrl('https://staging.example.com/orders-archive', 'https://staging.example.com/orders'), false);
    assert.equal(matchesExpectedUrl('http://staging.example.com/orders', 'https://staging.example.com/orders'), false);
  });

  test('evaluateRetestAssertions evaluates all 6 assertion kinds deterministically and fails closed on unevaluated selectors', () => {
    const passing = evaluateRetestAssertions({
      expectText: ['Total $0.00'],
      forbidText: ['-$10.00'],
      expectSelector: ['#receipt-ready'],
      forbidSelector: ['.error-banner'],
      expectUrl: ['/checkout/complete', 'https://staging.example.com/checkout'],
      expectStatus: [200],
      observedTexts: ['Checkout complete. Total $0.00'],
      selectorVisibility: { '#receipt-ready': true, '.error-banner': false },
      finalUrl: 'https://staging.example.com/checkout/complete?order=123',
      primaryStatus: 200,
    });
    assert.equal(passing.total, 7);
    assert.equal(passing.passed, 7);
    assert.equal(passing.failed, 0);

    // Failing assertions across selector visibility, URL segment boundary, status, and unevaluated forbid-selector
    const failing = evaluateRetestAssertions({
      expectText: ['Total $0.00'],
      expectSelector: ['#receipt-ready'],
      forbidSelector: ['.error-banner', '#missing-from-map'],
      expectUrl: ['/checkout/complete'],
      expectStatus: [200],
      observedTexts: ['Error applying coupon'],
      selectorVisibility: { '#receipt-ready': false, '.error-banner': true },
      finalUrl: 'https://staging.example.com/checkout/complete-failed',
      primaryStatus: 500,
    });
    assert.equal(failing.total, 6);
    assert.equal(failing.passed, 0);
    assert.equal(failing.failed, 6);
    assert.match(failing.results[3]!.reason, /was not evaluated/);
    assert.match(failing.results[5]!.reason, /expected HTTP 200, got HTTP 500/);

    // evaluateRetestOutcome refuses to count fixed when assertions failed, and keeps no-assertions demotion
    const rejected = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
      prHeadServed: true,
      hasEvidence: true,
      hasAssertions: true,
      assertions: failing,
    });
    assert.equal(rejected.counted, 'still-reproduces');
    assert.equal(rejected.result, 'failed');

    const demoted = evaluateRetestOutcome({
      reported: 'fixed',
      runEnd: 'completed',
      buildState: 'known',
      checkedSha: C2,
      priorBuildSha: C1,
      prHeadServed: true,
      hasEvidence: true,
      hasAssertions: false,
      assertions: { total: 0, passed: 0, failed: 0, results: [] },
    });
    assert.equal(demoted.counted, 'inconclusive');
    assert.equal(demoted.demotion, 'no-assertions');

    // Repeatable expectStatus uses set-membership (OR semantics): 200 or 204 both pass, 500 fails clearly
    const multiStatusOk = evaluateRetestAssertions({
      expectStatus: [200, 204],
      observedTexts: [],
      selectorVisibility: {},
      finalUrl: null,
      primaryStatus: 204,
    });
    assert.equal(multiStatusOk.total, 1);
    assert.equal(multiStatusOk.passed, 1);

    const multiStatusFail = evaluateRetestAssertions({
      expectStatus: [200, 204],
      observedTexts: [],
      selectorVisibility: {},
      finalUrl: null,
      primaryStatus: 500,
    });
    assert.equal(multiStatusFail.total, 1);
    assert.equal(multiStatusFail.failed, 1);
    assert.match(multiStatusFail.results[0]!.reason, /expected one of HTTP 200, 204, got HTTP 500/);
  });
});
