import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';

import {
  compileConfigToGovernance,
  containsPersonalData,
  containsSecret,
  freeTextProblem,
  mergeGovernedWithConfig,
  noGovernedInputs,
  parseFieldstationConfig,
  readFieldstationConfig,
} from '../src/index.ts';
import { validateGovernedInputs } from '../src/governed-file.ts';

const dir = mkdtempSync(join(tmpdir(), 'fieldstation-config-'));
after(() => rmSync(dir, { recursive: true, force: true }));

const validRaw = {
  version: '2026-12-17',
  policies: [
    {
      id: 'payments-risk',
      risk: 'high',
      paths: ['src/checkout.ts', 'src/payments/**'],
      text: 'Verify payment calculation edge cases and negative inputs before merge.',
      depth: 'deep',
      guidance: 'Check negative cents and refund paths.',
    },
  ],
  sufficiencyRules: [{ id: 'any-independent-human', role: null }],
  trustRules: [],
  ciConfig: [{ id: 'gha', covers: { source: 'actions' }, paths: ['.github/workflows/**'] }],
  aiApps: ['coderabbitai[bot]'],
  automationApps: ['dependabot[bot]'],
  claims: {
    places: ['pr-body'],
    checkboxes: [{ id: 'staging-qa', text: 'Verified checkout flow on staging' }],
    grammar: 'claims-table-1',
  },
  profiles: {
    staging: {
      origin: 'https://staging.example.com',
      depth: 'standard',
      buildMetaTag: 'app-commit',
    },
  },
};

describe('unified .fieldstation.json config schema', () => {
  test('parses valid config and compiles path-based policies to Governance', () => {
    const cfg = parseFieldstationConfig(validRaw);
    assert.equal(cfg.version, '2026-12-17');
    assert.equal(cfg.policies.length, 1);
    assert.equal(cfg.policies[0]!.risk, 'high');
    assert.equal(cfg.profiles?.staging?.origin, 'https://staging.example.com');

    const gov = compileConfigToGovernance(cfg);
    assert.equal(gov.approval, 'operator-supplied');
    assert.deepEqual(gov.roster, []);
    assert.deepEqual(gov.policies, [
      {
        id: 'payments-risk',
        version: '2026-12-17',
        selector: { paths: ['src/checkout.ts', 'src/payments/**'] },
        text: 'Verify payment calculation edge cases and negative inputs before merge.',
      },
    ]);
    assert.deepEqual(gov.sufficiencyRules, [{ id: 'any-independent-human', role: null }]);
    assert.equal(gov.claims?.grammar, 'claims-table-1');
  });

  test('reads from disk and merges external roster without putting PII in repo config', () => {
    const file = join(dir, '.fieldstation.json');
    writeFileSync(file, JSON.stringify(validRaw));
    const cfg = readFieldstationConfig(file);
    const external = {
      ...noGovernedInputs,
      version: 'tenant-roster-v1',
      roster: [{ actor: 'bob-reviewer', human: 'yes' as const, ai: 'no' as const, roles: ['maintainer'] }],
    };
    const merged = mergeGovernedWithConfig(cfg, external);
    assert.equal(merged.version, '2026-12-17+tenant-roster-v1');
    assert.deepEqual(merged.roster, external.roster);
    assert.equal(merged.policies.length, 1);
    assert.equal(merged.sufficiencyRules.length, 1);
  });

  test('refuses personal roster PII inside .fieldstation.json', () => {
    assert.throws(
      () => parseFieldstationConfig({ ...validRaw, roster: [{ actor: 'alice', human: 'yes', ai: 'no', roles: [] }] }),
      /personal roster PII must not be stored in \.fieldstation\.json/,
    );
  });

  test('refuses secrets, URL credentials, and @-mentions anywhere in .fieldstation.json', () => {
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          policies: [{ id: 'p1', risk: 'low', paths: ['src/**'], text: 'Ping @alice to check' }],
        }),
      /@-mention or email/,
    );
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          policies: [{ id: 'p1', risk: 'low', paths: ['src/**'], text: 'Use token ghp_1234567890abcdefghij1234567890' }],
        }),
      /secret or credential/,
    );
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          profiles: { staging: { origin: 'https://user:pass@staging.example.com' } },
        }),
      /credentials|username or password/,
    );
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          profiles: { staging: { origin: 'https://staging.example.com/app?token=abc123' } },
        }),
      /credentials|query/,
    );
  });

  test('refuses invalid risk tiers and invalid policy globs', () => {
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          policies: [{ id: 'p1', risk: 'critical', paths: ['src/**'], text: 'Check' }],
        }),
      /expected one of low, standard, high/,
    );
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          policies: [{ id: 'p1', risk: 'high', paths: ['/abs/path'], text: 'Check' }],
        }),
      /invalid \.fieldstation\.json/,
    );
  });

  test('allows scoped package path globs (@scope), rejects prototype pollution keys, and gives external --governed precedence', () => {
    const scoped = parseFieldstationConfig({
      ...validRaw,
      policies: [{ id: 'scoped-pkg', risk: 'standard', paths: ['packages/@acme/**'], text: 'Check scoped package changes' }],
      ciConfig: [{ id: 'gha', covers: { source: 'actions' }, paths: ['packages/@acme/**'] }],
    });
    assert.deepEqual(scoped.policies[0]!.paths, ['packages/@acme/**']);

    // Prototype-polluting profile key via JSON.parse
    const protoRaw = JSON.parse(
      JSON.stringify({ ...validRaw, profiles: { staging: { origin: 'https://staging.example.com' } } }).replace(
        '"staging"',
        '"__proto__"',
      ),
    );
    assert.throws(() => parseFieldstationConfig(protoRaw), /reserved property name/);

    // External --governed overrides repo .fieldstation.json on matching policy & ciConfig IDs
    const cfg = parseFieldstationConfig(validRaw);
    const external = {
      ...noGovernedInputs,
      version: 'tenant-strict-v2',
      policies: [
        {
          id: 'payments-risk',
          version: 'strict-2',
          selector: { paths: ['src/payments/**', 'src/billing/**'] },
          text: 'Strict external tenant payment verification policy',
        },
      ],
      ciConfig: [{ id: 'gha', covers: { source: 'status' as const, contextPrefix: 'ci/strict/' }, paths: ['.github/workflows/**'] }],
    };
    const merged = mergeGovernedWithConfig(cfg, external);
    assert.equal(merged.policies.length, 1);
    assert.equal(merged.policies[0]!.version, 'strict-2');
    assert.equal(merged.policies[0]!.text, 'Strict external tenant payment verification policy');
    assert.equal(merged.ciConfig.length, 1);
    assert.deepEqual(merged.ciConfig[0]!.covers, { source: 'status', contextPrefix: 'ci/strict/' });
  });

  test('validateGovernedInputs rejects secrets and @-mentions in external --governed policy/trust text', () => {
    const withPii = {
      ...noGovernedInputs,
      version: 'v1',
      policies: [{ id: 'p1', version: 'v1', selector: { paths: ['src/**'] }, text: 'Ping @alice before merging' }],
    };
    assert.throws(() => validateGovernedInputs(withPii, 'governed.json'), /secrets, @-mentions, or emails/);

    const withSecret = {
      ...noGovernedInputs,
      version: 'v1',
      trustRules: [{ id: 't1', statement: 'Use ghp_1234567890abcdefghij1234567890 for CI' }],
    };
    assert.throws(() => validateGovernedInputs(withSecret, 'governed.json'), /secrets, @-mentions, or emails/);

    const withIdPii = {
      ...noGovernedInputs,
      version: 'v1',
      policies: [{ id: 'owner-@alice', version: 'v1', selector: { paths: ['src/**'] }, text: 'Clean policy text' }],
    };
    assert.throws(() => validateGovernedInputs(withIdPii, 'governed.json'), /policies\[0\]\.id/);
  });

  test('validates non-secret profile formLogin config and rejects embedded credentials or cross-origin URLs', () => {
    const parsed = parseFieldstationConfig({
      ...validRaw,
      profiles: {
        staging: {
          origin: 'https://staging.example.com',
          depth: 'deep',
          formLogin: {
            url: '/login',
            usernameSelector: 'input[name="email"]',
            passwordSelector: 'input[type="password"]',
            submitSelector: 'button[type="submit"]',
            postLoginUrl: '/dashboard',
            postLoginSelector: '#app-shell',
            totpSelector: 'input[name="totp"]',
            extraFieldSelectors: { workspace: 'input[name="workspace"]' },
          },
        },
      },
    });
    assert.equal(parsed.profiles?.staging?.formLogin?.url, 'https://staging.example.com/login');
    assert.equal(parsed.profiles?.staging?.formLogin?.postLoginUrl, 'https://staging.example.com/dashboard');
    assert.equal(parsed.profiles?.staging?.formLogin?.totpSelector, 'input[name="totp"]');
    assert.deepEqual({ ...parsed.profiles?.staging?.formLogin?.extraFieldSelectors }, {
      workspace: 'input[name="workspace"]',
    });

    // Rejects any credential field inside repo-committed .fieldstation.json formLogin
    for (const secretField of ['username', 'password', 'totpSecret', 'extraFields']) {
      assert.throws(
        () =>
          parseFieldstationConfig({
            ...validRaw,
            profiles: {
              staging: {
                origin: 'https://staging.example.com',
                formLogin: {
                  url: '/login',
                  usernameSelector: '#u',
                  passwordSelector: '#p',
                  submitSelector: '#s',
                  postLoginUrl: '/dashboard',
                  [secretField]: 'never-commit-me',
                },
              },
            },
          }),
        /credential values must never be stored in \.fieldstation\.json/,
      );
    }

    // Rejects cross-origin login URL, missing postLogin indicator, and [value=...] selectors
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          profiles: {
            staging: {
              origin: 'https://staging.example.com',
              formLogin: {
                url: 'https://evil.example.com/login',
                usernameSelector: '#u',
                passwordSelector: '#p',
                submitSelector: '#s',
                postLoginUrl: '/dashboard',
              },
            },
          },
        }),
      /must match profile origin/,
    );
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          profiles: {
            staging: {
              origin: 'https://staging.example.com',
              formLogin: {
                url: '/login',
                usernameSelector: '#u',
                passwordSelector: '#p',
                submitSelector: '#s',
              },
            },
          },
        }),
      /at least one of postLoginUrl or postLoginSelector/,
    );
    for (const badSelector of [
      'input[value^="a"]',
      'input[/*x*/value^="a"]',
      'input[\\76 alue^="a"]',
      'input[*|value^="a"]',
    ]) {
      assert.throws(
        () =>
          parseFieldstationConfig({
            ...validRaw,
            profiles: {
              staging: {
                origin: 'https://staging.example.com',
                formLogin: {
                  url: '/login',
                  usernameSelector: badSelector,
                  passwordSelector: '#p',
                  submitSelector: '#s',
                  postLoginUrl: '/dashboard',
                },
              },
            },
          }),
        /must not (?:match input \[value\]|contain backslash escapes or comments)/,
      );
    }

    // Rejects login url already matching postLoginUrl when no postLoginSelector is given
    assert.throws(
      () =>
        parseFieldstationConfig({
          ...validRaw,
          profiles: {
            staging: {
              origin: 'https://staging.example.com',
              formLogin: {
                url: '/login',
                usernameSelector: '#u',
                passwordSelector: '#p',
                submitSelector: '#s',
                postLoginUrl: '/login',
              },
            },
          },
        }),
      /login url already matches postLoginUrl/,
    );
  });
});

describe('free-text PII and secret guard', () => {
  test('accepts normal engineering prose', () => {
    assert.equal(freeTextProblem('Verified checkout refund flow on staging build 6030aa0'), null);
    assert.equal(containsPersonalData('No mentions here (100% clean)'), false);
    assert.equal(containsSecret('Checked error handling for invalid inputs'), false);
  });

  test('rejects @-mentions, emails, and secrets including JWTs, AWS ASIA keys, and cookies', () => {
    for (const pii of ['Checked with @alice', 'Reviewed by @coderabbitai[bot]', 'Contact bob@example.com']) {
      assert.match(freeTextProblem(pii) ?? '', /@ before a letter or digit/, pii);
    }
    for (const secret of [
      'Token ghp_1234567890abcdefghij1234567890',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig',
      'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123',
      'Key sk-proj-abcdefghijklmnopqrstuvwxyz1234',
      'AWS AKIAIOSFODNN7EXAMPLE',
      'AWS temp ASIAIOSFODNN7EXAMPLE',
      'Cookie: session=supersecretvalue',
      'Set-Cookie: sid=xyz123; HttpOnly',
      'api_key=supersecretvalue',
      'Visit https://staging.example.com?token=secret123',
      '-----BEGIN RSA PRIVATE KEY-----',
    ]) {
      assert.match(freeTextProblem(secret) ?? '', /secret or credential/, secret);
    }
  });
});
