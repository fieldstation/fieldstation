// Pure 0-token retest verdict, deterministic assertion grading, and demotion rules
// (zero runtime deps, pure ES2024, NO node:* / DOM / clock / crypto).
//
// Lifted from legacy Fieldstation `retests.ts` / `retestCount`:
// A reported "fixed" outcome never counts as fixed if the run did not complete,
// if the served build could not be verified, if the retest ran against the exact
// same build SHA where the issue was originally observed, or if open prior
// findings have no passing automated assertions.

import type { BuildState } from '../evidence/bundle.ts';

export const RETEST_OUTCOMES = [
  'fixed',
  'still-reproduces',
  'partly-fixed',
  'inconclusive',
] as const;
export type RetestOutcome = (typeof RETEST_OUTCOMES)[number];

/** A retest outcome, or that a finding was not retested at all. */
export type RetestState = RetestOutcome | 'not-retested';

export type RetestDemotion =
  | 'not-completed'
  | 'same-build'
  | 'unverified-build'
  | 'unserved-head'
  | 'no-evidence'
  | 'no-assertions';

export type RetestResult = 'passed' | 'failed' | 'unknown';

export const RETEST_ASSERTION_KINDS = [
  'expect-text',
  'forbid-text',
  'expect-selector',
  'forbid-selector',
  'expect-url',
  'expect-status',
] as const;
export type RetestAssertionKind = (typeof RETEST_ASSERTION_KINDS)[number];

export interface RetestAssertionResult {
  readonly kind: RetestAssertionKind;
  readonly target: string;
  readonly passed: boolean;
  readonly reason: string;
}

export interface RetestAssertionsSummary {
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly results: readonly RetestAssertionResult[];
}

export interface RetestAssertionsInput {
  readonly expectText?: readonly string[] | undefined;
  readonly forbidText?: readonly string[] | undefined;
  readonly expectSelector?: readonly string[] | undefined;
  readonly forbidSelector?: readonly string[] | undefined;
  readonly expectUrl?: readonly string[] | undefined;
  readonly expectStatus?: readonly number[] | undefined;
  readonly observedTexts: readonly string[];
  /** Evaluated DOM visibility map (`true` = visible matching element, `false` = absent/hidden). */
  readonly selectorVisibility: Readonly<Record<string, boolean>>;
  readonly finalUrl: string | null;
  readonly primaryStatus: number | null;
}

interface ParsedHttpUrl {
  readonly origin: string;
  readonly pathname: string;
}

const HTTP_URL_RE = /^(https?):\/\/([^/?#\\]+)(\/[^?#\\]*)?(?:\?[^#]*)?(?:#.*)?$/i;
const PORT_RE = /^(\d{1,5})$/;
const IPV6_LITERAL_RE = /^\[[0-9a-f:.]+\]$/;
const ENCODED_DOT_SEGMENT_RE = /^(?:\.|%2e){1,2}$/i;

function normalizePathname(rawPath: string): string | null {
  if (!rawPath.startsWith('/') || rawPath.includes('\\')) return null;
  const segments = rawPath.split('/');
  for (const seg of segments) {
    if (seg === '.' || seg === '..' || ENCODED_DOT_SEGMENT_RE.test(seg)) return null;
  }
  let normalized = rawPath;
  while (normalized.length > 1 && normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function parseAuthority(rawAuthority: string, scheme: 'http' | 'https'): string | null {
  if (
    rawAuthority.length === 0 ||
    rawAuthority.includes('@') ||
    rawAuthority.includes('\\') ||
    /[\x00-\x1f\x7f\s]/.test(rawAuthority)
  ) {
    return null;
  }
  let host: string;
  let portStr: string | null = null;
  if (rawAuthority.startsWith('[')) {
    const closeIdx = rawAuthority.indexOf(']');
    if (closeIdx <= 1) return null;
    host = rawAuthority.slice(0, closeIdx + 1).toLowerCase();
    if (!IPV6_LITERAL_RE.test(host) || !host.includes(':')) return null;
    const rest = rawAuthority.slice(closeIdx + 1);
    if (rest.length > 0) {
      if (!rest.startsWith(':')) return null;
      portStr = rest.slice(1);
    }
  } else {
    const colonIdx = rawAuthority.indexOf(':');
    if (colonIdx >= 0) {
      if (rawAuthority.indexOf(':', colonIdx + 1) >= 0) return null;
      host = rawAuthority.slice(0, colonIdx).toLowerCase();
      portStr = rawAuthority.slice(colonIdx + 1);
    } else {
      host = rawAuthority.toLowerCase();
    }
  }
  if (host.length === 0) return null;
  if (portStr !== null) {
    if (portStr.length === 0 || !PORT_RE.test(portStr)) return null;
    const portNum = Number(portStr);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
    if ((scheme === 'http' && portNum === 80) || (scheme === 'https' && portNum === 443)) {
      return host;
    }
    return `${host}:${portNum}`;
  }
  return host;
}

function parsePureHttpUrl(raw: string): ParsedHttpUrl | null {
  if (/[\x00-\x1f\x7f\s]/.test(raw) || raw.includes('\\')) return null;
  const m = HTTP_URL_RE.exec(raw);
  if (m === null) return null;
  const scheme = m[1]!.toLowerCase() as 'http' | 'https';
  const authority = parseAuthority(m[2]!, scheme);
  if (authority === null) return null;
  const pathname = normalizePathname(m[3] ?? '/');
  if (pathname === null) return null;
  return { origin: `${scheme}://${authority}`, pathname };
}

/**
 * Validates and normalizes an `--expect-url` pattern: either an absolute path
 * prefix starting with `/` (not `//`, no query/hash, no backslashes or dot segments)
 * or a full `http(s)://` URL prefix (no credentials, no query/hash, no dot segments).
 */
export function validateExpectUrlPattern(raw: string): string | null {
  if (raw.length === 0 || /[\x00-\x1f\x7f\s]/.test(raw) || raw.includes('\\')) return null;
  if (raw.includes('?') || raw.includes('#')) return null;
  if (raw.startsWith('/')) {
    if (raw.startsWith('//')) return null;
    return normalizePathname(raw);
  }
  const parsed = parsePureHttpUrl(raw);
  if (parsed === null) return null;
  return parsed.pathname === '/' ? parsed.origin : `${parsed.origin}${parsed.pathname}`;
}

function matchesPathSegmentBoundary(actualPath: string, expectedPath: string): boolean {
  if (expectedPath === '/') return true;
  if (actualPath === expectedPath) return true;
  return actualPath.startsWith(`${expectedPath}/`);
}

/**
 * Pure segment-boundary URL matcher for `--expect-url`.
 * - Path prefixes (e.g. `/dashboard`) match `/dashboard` and `/dashboard/settings`,
 *   never `/dashboard-evil`.
 * - Full URLs (e.g. `https://staging.example.com/orders`) require exact normalized
 *   origin match plus segment-boundary path match.
 */
export function matchesExpectedUrl(actualUrl: string, expectedPattern: string): boolean {
  const normalizedExpected = validateExpectUrlPattern(expectedPattern);
  if (normalizedExpected === null) return false;
  const actual = parsePureHttpUrl(actualUrl);
  if (actual === null) return false;
  if (normalizedExpected.startsWith('/')) {
    return matchesPathSegmentBoundary(actual.pathname, normalizedExpected);
  }
  const expected = parsePureHttpUrl(normalizedExpected);
  if (expected === null) return false;
  return actual.origin === expected.origin && matchesPathSegmentBoundary(actual.pathname, expected.pathname);
}

/**
 * Evaluates all configured deterministic retest assertions purely from captured
 * verifier observations. Never performs I/O or DOM access.
 */
export function evaluateRetestAssertions(input: RetestAssertionsInput): RetestAssertionsSummary {
  const results: RetestAssertionResult[] = [];

  for (const needle of input.expectText ?? []) {
    if (needle.length === 0) continue;
    const passed = input.observedTexts.some((t) => t.includes(needle));
    results.push({
      kind: 'expect-text',
      target: needle,
      passed,
      reason: passed ? 'expected text found in page snapshot' : `missing expected text ${JSON.stringify(needle)}`,
    });
  }

  for (const needle of input.forbidText ?? []) {
    if (needle.length === 0) continue;
    const found = input.observedTexts.some((t) => t.includes(needle));
    const passed = !found;
    results.push({
      kind: 'forbid-text',
      target: needle,
      passed,
      reason: passed ? 'forbidden text absent from page snapshot' : `found forbidden text ${JSON.stringify(needle)}`,
    });
  }

  for (const selector of input.expectSelector ?? []) {
    if (selector.length === 0) continue;
    const evaluated = Object.prototype.hasOwnProperty.call(input.selectorVisibility, selector);
    const visible = evaluated && input.selectorVisibility[selector] === true;
    results.push({
      kind: 'expect-selector',
      target: selector,
      passed: visible,
      reason: visible
        ? `selector ${JSON.stringify(selector)} is visible`
        : evaluated
          ? `expected selector ${JSON.stringify(selector)} was not visible`
          : `expected selector ${JSON.stringify(selector)} was not evaluated`,
    });
  }

  for (const selector of input.forbidSelector ?? []) {
    if (selector.length === 0) continue;
    const evaluated = Object.prototype.hasOwnProperty.call(input.selectorVisibility, selector);
    const passed = evaluated && input.selectorVisibility[selector] === false;
    results.push({
      kind: 'forbid-selector',
      target: selector,
      passed,
      reason: passed
        ? `forbidden selector ${JSON.stringify(selector)} is not visible`
        : evaluated
          ? `forbidden selector ${JSON.stringify(selector)} was visible`
          : `forbidden selector ${JSON.stringify(selector)} was not evaluated`,
    });
  }

  for (const expectedUrl of input.expectUrl ?? []) {
    if (expectedUrl.length === 0) continue;
    const passed = input.finalUrl !== null && matchesExpectedUrl(input.finalUrl, expectedUrl);
    results.push({
      kind: 'expect-url',
      target: expectedUrl,
      passed,
      reason: passed
        ? `final URL matched ${JSON.stringify(expectedUrl)}`
        : input.finalUrl === null
          ? `final URL unavailable (expected ${JSON.stringify(expectedUrl)})`
          : `final URL ${JSON.stringify(input.finalUrl)} did not match ${JSON.stringify(expectedUrl)}`,
    });
  }

  const uniqueExpectedStatuses: number[] = [];
  for (const code of input.expectStatus ?? []) {
    if (!uniqueExpectedStatuses.includes(code)) uniqueExpectedStatuses.push(code);
  }
  if (uniqueExpectedStatuses.length > 0) {
    const passed = input.primaryStatus !== null && uniqueExpectedStatuses.includes(input.primaryStatus);
    const expectedLabel = uniqueExpectedStatuses.join('|');
    const expectedPhrase =
      uniqueExpectedStatuses.length === 1
        ? `HTTP ${uniqueExpectedStatuses[0]}`
        : `one of HTTP ${uniqueExpectedStatuses.join(', ')}`;
    results.push({
      kind: 'expect-status',
      target: expectedLabel,
      passed,
      reason: passed
        ? `primary document returned HTTP ${input.primaryStatus}`
        : input.primaryStatus === null
          ? `primary document HTTP status unavailable (expected ${expectedPhrase})`
          : `expected ${expectedPhrase}, got HTTP ${input.primaryStatus}`,
    });
  }

  let passedCount = 0;
  for (const r of results) {
    if (r.passed) passedCount++;
  }
  return {
    total: results.length,
    passed: passedCount,
    failed: results.length - passedCount,
    results,
  };
}

export const RETEST_WORDS: Readonly<Record<RetestState, string>> = {
  fixed: 'Fixed',
  'still-reproduces': 'Still reproduces',
  'partly-fixed': 'Partly fixed',
  inconclusive: 'Inconclusive',
  'not-retested': 'Not retested',
};

/** Each outcome's pass/fail/unknown mark (unknown is first-class). */
export const RETEST_RESULTS: Readonly<Record<RetestState, RetestResult>> = {
  fixed: 'passed',
  'still-reproduces': 'failed',
  'partly-fixed': 'failed',
  inconclusive: 'unknown',
  'not-retested': 'unknown',
};

export interface RetestEvaluationInput {
  readonly reported: RetestOutcome;
  readonly runEnd: string | null;
  readonly buildState: BuildState;
  readonly checkedSha: string | null;
  readonly priorBuildSha: string | null;
  /** Whether the served build matched the PR's expected head SHA (`false` demotes `fixed`). */
  readonly prHeadServed?: boolean | null | undefined;
  /** Whether the retest captured at least one non-withheld piece of evidence (`false` demotes `fixed`). */
  readonly hasEvidence?: boolean | undefined;
  /** Whether automated assertions (or absence of prior findings) verified the fix (`false` demotes `fixed`). */
  readonly hasAssertions?: boolean | undefined;
  /** Optional pure assertion summary; any failed assertion prevents counting as `fixed`. */
  readonly assertions?: RetestAssertionsSummary | undefined;
}

export interface RetestEvaluation {
  readonly reported: RetestOutcome;
  readonly counted: RetestOutcome;
  readonly demotion: RetestDemotion | null;
  readonly result: RetestResult;
}

/**
 * Evaluates a reported retest outcome against run completion, assertion outcomes,
 * and build provenance. Only `fixed` can be demoted; failures are never promoted.
 */
export function evaluateRetestOutcome(input: RetestEvaluationInput): RetestEvaluation {
  if (input.assertions !== undefined && input.assertions.failed > 0 && input.reported === 'fixed') {
    return {
      reported: input.reported,
      counted: 'still-reproduces',
      demotion: null,
      result: 'failed',
    };
  }
  if (input.reported !== 'fixed') {
    return {
      reported: input.reported,
      counted: input.reported,
      demotion: null,
      result: RETEST_RESULTS[input.reported],
    };
  }
  if (input.runEnd !== 'completed') {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'not-completed',
      result: 'unknown',
    };
  }
  if (input.buildState !== 'known' || input.checkedSha === null) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'unverified-build',
      result: 'unknown',
    };
  }
  if (input.prHeadServed === false) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'unserved-head',
      result: 'unknown',
    };
  }
  if (input.priorBuildSha !== null && input.checkedSha === input.priorBuildSha) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'same-build',
      result: 'unknown',
    };
  }
  if (input.hasEvidence === false) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'no-evidence',
      result: 'unknown',
    };
  }
  if (input.hasAssertions === false) {
    return {
      reported: input.reported,
      counted: 'inconclusive',
      demotion: 'no-assertions',
      result: 'unknown',
    };
  }
  return {
    reported: 'fixed',
    counted: 'fixed',
    demotion: null,
    result: 'passed',
  };
}

/** Human-readable copy for a retest state, explaining why when demoted. */
export function retestWords(
  state: RetestState,
  demotion: RetestDemotion | null = null,
): string {
  if (demotion === 'not-completed') return 'Inconclusive (run did not complete)';
  if (demotion === 'same-build') return 'Not reproduced on the same build';
  if (demotion === 'unverified-build') return 'Inconclusive (served build unverified)';
  if (demotion === 'unserved-head') return 'Inconclusive (PR head not served)';
  if (demotion === 'no-evidence') return 'Inconclusive (no non-withheld capture evidence)';
  if (demotion === 'no-assertions') return 'Inconclusive (steps replayed; no automated assertions to verify fix)';
  return RETEST_WORDS[state];
}

const RETEST_SUMMARY_ORDER: readonly RetestState[] = [
  'fixed',
  'partly-fixed',
  'still-reproduces',
  'inconclusive',
  'not-retested',
];

/** Concise count summary (e.g. "1 fixed, 1 still reproduces"), or null if empty. */
export function retestsLine(states: readonly RetestState[]): string | null {
  const parts: string[] = [];
  for (const s of RETEST_SUMMARY_ORDER) {
    let n = 0;
    for (const t of states) {
      if (t === s) n++;
    }
    if (n > 0) parts.push(`${n} ${RETEST_WORDS[s].toLowerCase()}`);
  }
  return parts.length === 0 ? null : parts.join(', ');
}
