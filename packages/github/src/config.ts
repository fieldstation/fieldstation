// Unified repository configuration (`.fieldstation.json`): combines path-based
// risk/governance policies, sufficiency/trust/CI-config rules, optional governed
// claims, and optional local verification profiles into a single repo-committed
// file, compiling cleanly to `@fieldstationsh/core`'s `Governance`.
//
// Invariants:
// - Never stores secrets (tokens, API keys, URL credentials, auth headers).
// - Never stores personal roster PII inside the repository (`roster` is refused
//   here and supplied out-of-band via an external `--governed` file).

import { readFileSync } from 'node:fs';

import { validateCollectedInput, type Governance, type Policy } from '@fieldstationsh/core';

import { noGovernedInputs } from './governed-file.ts';

export const RISK_TIERS = ['low', 'standard', 'high'] as const;
export type RiskTier = (typeof RISK_TIERS)[number];

export const REVIEW_DEPTHS = ['quick', 'standard', 'deep', 'break-glass'] as const;
export type ReviewDepth = (typeof REVIEW_DEPTHS)[number];

/** One path-based risk/governance policy in `.fieldstation.json`. */
export type ConfigPolicy = {
  readonly id: string;
  readonly version?: string;
  readonly risk: RiskTier;
  readonly paths: readonly string[];
  readonly text: string;
  readonly depth?: ReviewDepth;
  readonly guidance?: string;
};

/** Declarative non-secret HTML form sign-in configuration for a local verification profile. */
export type FormLoginConfig = {
  /** Login page path (e.g. "/login") or full http(s) URL strictly on the profile's `origin`. */
  readonly url: string;
  readonly usernameSelector: string;
  readonly passwordSelector: string;
  readonly submitSelector: string;
  /** Optional post-login URL prefix (path or full URL on the profile's `origin`). */
  readonly postLoginUrl?: string;
  /** Optional CSS selector whose presence confirms sign-in succeeded. */
  readonly postLoginSelector?: string;
  /** Optional CSS selector for a TOTP / 2FA code input (secret seed lives in OS keyring `formLogin.totpSecret`). */
  readonly totpSelector?: string;
  /** Optional map of logical extra field names to CSS selectors (values live in OS keyring `formLogin.extraFields`). */
  readonly extraFieldSelectors?: Readonly<Record<string, string>>;
};

/** Optional non-secret local browser verification profile (URL origin, depth, meta tag, formLogin, and preview auto-discovery). */
export type LocalVerifyProfile = {
  readonly origin: string;
  readonly depth?: ReviewDepth;
  readonly buildMetaTag?: string;
  readonly formLogin?: FormLoginConfig;
  /** Explicit hostname allowlist for `fst verify --auto-url` (exact host or `*.suffix.tld` with >=2 suffix labels). */
  readonly allowedPreviewHosts?: readonly string[];
  /** Optional default GitHub Deployment environment filter for `fst verify --auto-url`. */
  readonly environment?: string;
};

/** Validated `.fieldstation.json` document (zero secrets, zero personal roster PII). */
export type FieldstationConfig = {
  readonly version: string;
  readonly policies: readonly ConfigPolicy[];
  readonly sufficiencyRules: Governance['sufficiencyRules'];
  readonly authorizationRules: Governance['authorizationRules'];
  readonly trustRules: Governance['trustRules'];
  readonly ciConfig: Governance['ciConfig'];
  readonly aiApps: Governance['aiApps'];
  readonly automationApps: Governance['automationApps'];
  readonly prompterSources: Governance['prompterSources'];
  readonly claims?: NonNullable<Governance['claims']>;
  readonly profiles?: Readonly<Record<string, LocalVerifyProfile>>;
};

/** Catches email addresses and GitHub `@`-mentions (`@login`, `@app[bot]`, `a@b`). */
export const personalDataPattern = /@[A-Za-z0-9]/;

/** Common credential and secret formats that must never reach ledgers or repo config. */
const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  /\bsk-(?:live|test|proj|ant-api\d+)?-[A-Za-z0-9_-]{16,}\b/,
  /\bsk-[A-Za-z0-9]{20,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{35}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  /\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*/i,
  /\bBasic\s+[A-Za-z0-9+/]{12,}={0,2}/i,
  /\b(?:Set-)?Cookie:\s*[^\r\n]{8,}/i,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /https?:\/\/[^/\s:@]+:[^/\s@]+@/,
  /[?&](?:token|api[_-]?key|secret|password|passwd|auth|access[_-]?token|session)=[^&\s]+/i,
  /\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|private[_-]?key|password|secret[_-]?key)\s*[:=]\s*["']?[^\s"']{6,}/i,
];

export function containsPersonalData(text: string): boolean {
  return personalDataPattern.test(text);
}

export function containsSecret(text: string): boolean {
  return SECRET_PATTERNS.some((p) => p.test(text));
}

/**
 * Checks operator free text or repo config prose for `@`-mentions/emails and secrets.
 * Returns a sanitized reason (never echoing the offending text) or `null` when clean.
 */
export function freeTextProblem(text: string): string | null {
  if (containsSecret(text)) {
    return 'free text appears to contain a secret or credential; ledgers are immutable and never store secrets';
  }
  if (containsPersonalData(text)) {
    return "free text has an @ before a letter or digit, which can be an email address or an @-mention; the ledger can't erase it, so rephrase it without personal data";
  }
  return null;
}

const ALLOWED_TOP_KEYS = new Set([
  'version',
  'policies',
  'sufficiencyRules',
  'authorizationRules',
  'trustRules',
  'ciConfig',
  'aiApps',
  'automationApps',
  'prompterSources',
  'claims',
  'profiles',
]);

const ALLOWED_POLICY_KEYS = new Set(['id', 'version', 'risk', 'paths', 'text', 'depth', 'guidance']);
const ALLOWED_PROFILE_KEYS = new Set([
  'origin',
  'depth',
  'buildMetaTag',
  'formLogin',
  'allowedPreviewHosts',
  'environment',
]);
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;
const MAX_ALLOWED_PREVIEW_HOSTS = 32;

function isDisallowedPreviewIp(octets: readonly number[]): boolean {
  const [a, b] = octets;
  // Reject unspecified (0.0.0.0/8), loopback (127.0.0.0/8), and link-local/IMDS (169.254.0.0/16)
  return a === 0 || a === 127 || (a === 169 && b === 254);
}

/**
 * Validates and normalizes a single `allowedPreviewHosts` entry (exact hostname or
 * single-prefix wildcard `*.<suffix>` where `<suffix>` has at least two DNS labels,
 * e.g. `*.vercel.app`, `*.pages.dev`, `*.preview.example.com`).
 * Rejects bare `*`, single-label wildcards like `*.com`, loopback/link-local hosts,
 * schemes, paths, ports, and credentials.
 */
export function validatePreviewHostPattern(raw: string): string | null {
  if (/[\x00-\x1f\x7f\s]/.test(raw)) return null;
  const lower = raw.toLowerCase();
  if (lower.length === 0 || lower.length > 253) return null;
  if (
    lower.includes('://') ||
    lower.includes('/') ||
    lower.includes(':') ||
    lower.includes('@') ||
    lower.includes('?') ||
    lower.includes('#') ||
    lower.endsWith('.')
  ) {
    return null;
  }

  if (lower.startsWith('*.')) {
    const suffix = lower.slice(2);
    if (suffix.includes('*')) return null;
    const labels = suffix.split('.');
    if (labels.length < 2) return null;
    if (!labels.every((l) => DNS_LABEL_RE.test(l))) return null;
    // Reject all-numeric TLD (prevents IP-like wildcard patterns such as `*.1.2`)
    if (/^\d+$/.test(labels[labels.length - 1]!)) return null;
    if (labels[labels.length - 1] === 'localhost') return null;
    return `*.${suffix}`;
  }

  if (lower.includes('*')) return null;
  if (lower === 'localhost' || lower.endsWith('.localhost')) return null;
  if (IPV4_RE.test(lower)) {
    const parts = lower.split('.');
    if (!parts.every((p) => IPV4_OCTET_RE.test(p))) return null;
    const octets = parts.map(Number);
    if (!octets.every((n) => n >= 0 && n <= 255)) return null;
    return isDisallowedPreviewIp(octets) ? null : lower;
  }
  const labels = lower.split('.');
  if (labels.length < 2) return null;
  if (!labels.every((l) => DNS_LABEL_RE.test(l))) return null;
  if (/^\d+$/.test(labels[labels.length - 1]!)) return null;
  return lower;
}

/** True when `hostname` matches any validated `allowedPreviewHosts` pattern. */
export function matchesAllowedPreviewHost(
  hostname: string,
  patterns: readonly string[],
): boolean {
  const host = hostname.toLowerCase();
  if (host.length === 0 || host.endsWith('.') || /[\x00-\x1f\x7f\s]/.test(host)) {
    return false;
  }
  for (const rawPattern of patterns) {
    const pattern = validatePreviewHostPattern(rawPattern);
    if (pattern === null) continue;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1); // e.g. `.vercel.app`
      if (host.endsWith(suffix) && host.length > suffix.length) {
        const prefix = host.slice(0, host.length - suffix.length);
        const prefixLabels = prefix.split('.');
        if (prefixLabels.every((l) => DNS_LABEL_RE.test(l))) {
          return true;
        }
      }
    } else if (host === pattern) {
      return true;
    }
  }
  return false;
}
const ALLOWED_FORM_LOGIN_KEYS = new Set([
  'url',
  'usernameSelector',
  'passwordSelector',
  'submitSelector',
  'postLoginUrl',
  'postLoginSelector',
  'totpSelector',
  'extraFieldSelectors',
]);
const FORBIDDEN_FORM_LOGIN_SECRET_KEYS = new Set([
  'username',
  'user',
  'email',
  'password',
  'pass',
  'passwd',
  'totpSecret',
  'totp',
  'secret',
  'token',
  'extraFields',
  'credentials',
  'cookies',
  'headers',
]);
const SAFE_EXTRA_FIELD_KEY = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);

function validateOrigin(raw: unknown, at: string, problems: string[]): string {
  if (typeof raw !== 'string' || raw.trim() === '') {
    problems.push(`${at}: expected a non-empty origin URL`);
    return '';
  }
  if (containsSecret(raw) || containsPersonalData(raw)) {
    problems.push(`${at}: origin must not contain credentials, query tokens, or @-mentions`);
    return '';
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    problems.push(`${at}: invalid URL`);
    return '';
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    problems.push(`${at}: origin protocol must be http: or https:`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    problems.push(`${at}: origin must not embed username or password`);
  }
  if (parsed.search !== '' || parsed.hash !== '' || (parsed.pathname !== '/' && parsed.pathname !== '')) {
    problems.push(`${at}: origin must be scheme + host (+ optional port) with no path, query, or hash`);
  }
  return parsed.origin;
}

const RESERVED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function validateProfileUrl(raw: unknown, profileOrigin: string, at: string, problems: string[]): string | null {
  if (typeof raw !== 'string' || raw.trim() === '') {
    problems.push(`${at}: expected a non-empty path (e.g. "/login") or http(s) URL`);
    return null;
  }
  const trimmed = raw.trim();
  if (containsSecret(trimmed) || containsPersonalData(trimmed)) {
    problems.push(`${at}: must not contain credentials, query tokens, or @-mentions`);
    return null;
  }
  let parsed: URL;
  try {
    parsed = trimmed.startsWith('/') ? new URL(trimmed, profileOrigin) : new URL(trimmed);
  } catch {
    problems.push(`${at}: invalid URL or path`);
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    problems.push(`${at}: protocol must be http: or https:`);
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    problems.push(`${at}: must not embed username or password`);
    return null;
  }
  if (profileOrigin !== '' && parsed.origin !== profileOrigin) {
    problems.push(`${at}: origin ${parsed.origin} must match profile origin ${profileOrigin}`);
    return null;
  }
  return parsed.href;
}

function validateFormSelector(raw: unknown, at: string, problems: string[]): string | null {
  if (typeof raw !== 'string' || raw.trim() === '') {
    problems.push(`${at}: expected a non-empty CSS selector`);
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length > 256) {
    problems.push(`${at}: CSS selector exceeds 256 characters`);
    return null;
  }
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    problems.push(`${at}: CSS selector must not contain control characters`);
    return null;
  }
  if (trimmed.includes('\\') || trimmed.includes('/*')) {
    problems.push(`${at}: CSS selector must not contain backslash escapes or comments`);
    return null;
  }
  if (/\[\s*(?:[^|\]]*\|)?\s*value\b/i.test(trimmed)) {
    problems.push(`${at}: CSS selector must not match input [value] attributes`);
    return null;
  }
  return trimmed;
}

function formUrlMatchesPostLogin(loginHref: string, postLoginHref: string): boolean {
  const login = new URL(loginHref);
  const post = new URL(postLoginHref);
  if (login.origin !== post.origin) return false;
  if (post.pathname === '/') return login.pathname === '/';
  const normPost = post.pathname.endsWith('/') ? post.pathname.slice(0, -1) : post.pathname;
  return login.pathname === normPost || login.pathname.startsWith(`${normPost}/`);
}

function validateFormLoginConfig(raw: unknown, profileOrigin: string, at: string, problems: string[]): FormLoginConfig | null {
  if (!isObject(raw)) {
    problems.push(`${at}: expected an object`);
    return null;
  }
  for (const k of Object.keys(raw)) {
    if (FORBIDDEN_FORM_LOGIN_SECRET_KEYS.has(k)) {
      problems.push(
        `${at}.${k}: credential values must never be stored in .fieldstation.json; store formLogin secrets in the OS keyring via \`fst creds set <slot>\``,
      );
    } else if (!ALLOWED_FORM_LOGIN_KEYS.has(k)) {
      problems.push(`${at}.${k}: unexpected field`);
    }
  }
  const url = validateProfileUrl(raw.url, profileOrigin, `${at}.url`, problems);
  const usernameSelector = validateFormSelector(raw.usernameSelector, `${at}.usernameSelector`, problems);
  const passwordSelector = validateFormSelector(raw.passwordSelector, `${at}.passwordSelector`, problems);
  const submitSelector = validateFormSelector(raw.submitSelector, `${at}.submitSelector`, problems);

  const postLoginUrl =
    raw.postLoginUrl === undefined
      ? undefined
      : validateProfileUrl(raw.postLoginUrl, profileOrigin, `${at}.postLoginUrl`, problems);
  const postLoginSelector =
    raw.postLoginSelector === undefined
      ? undefined
      : validateFormSelector(raw.postLoginSelector, `${at}.postLoginSelector`, problems);
  const totpSelector =
    raw.totpSelector === undefined
      ? undefined
      : validateFormSelector(raw.totpSelector, `${at}.totpSelector`, problems);

  if (raw.postLoginUrl === undefined && raw.postLoginSelector === undefined) {
    problems.push(`${at}: specify at least one of postLoginUrl or postLoginSelector to verify sign-in succeeded`);
  }
  if (
    url !== null &&
    postLoginUrl !== undefined &&
    postLoginUrl !== null &&
    postLoginSelector === undefined &&
    formUrlMatchesPostLogin(url, postLoginUrl)
  ) {
    problems.push(
      `${at}.postLoginUrl: login url already matches postLoginUrl; also specify postLoginSelector or use a distinct postLoginUrl`,
    );
  }

  let extraFieldSelectors: Record<string, string> | undefined;
  if (raw.extraFieldSelectors !== undefined) {
    if (!isObject(raw.extraFieldSelectors)) {
      problems.push(`${at}.extraFieldSelectors: expected an object mapping field names to CSS selectors`);
    } else {
      extraFieldSelectors = Object.create(null) as Record<string, string>;
      for (const [fieldName, selVal] of Object.entries(raw.extraFieldSelectors)) {
        if (RESERVED_KEYS.has(fieldName) || !SAFE_EXTRA_FIELD_KEY.test(fieldName)) {
          problems.push(`${at}.extraFieldSelectors.${fieldName}: invalid field name`);
          continue;
        }
        const checkedSel = validateFormSelector(selVal, `${at}.extraFieldSelectors.${fieldName}`, problems);
        if (checkedSel !== null) extraFieldSelectors[fieldName] = checkedSel;
      }
      if (Object.keys(extraFieldSelectors).length === 0) {
        extraFieldSelectors = undefined;
      }
    }
  }

  if (
    url === null ||
    usernameSelector === null ||
    passwordSelector === null ||
    submitSelector === null ||
    postLoginUrl === null ||
    postLoginSelector === null ||
    totpSelector === null
  ) {
    return null;
  }

  return {
    url,
    usernameSelector,
    passwordSelector,
    submitSelector,
    ...(postLoginUrl !== undefined ? { postLoginUrl } : {}),
    ...(postLoginSelector !== undefined ? { postLoginSelector } : {}),
    ...(totpSelector !== undefined ? { totpSelector } : {}),
    ...(extraFieldSelectors !== undefined ? { extraFieldSelectors } : {}),
  };
}

function scanStringsForSecrets(value: unknown, path: string, problems: string[], allowAtPaths = false): void {
  if (typeof value === 'string') {
    if (containsSecret(value)) problems.push(`${path}: appears to contain a secret or credential`);
    if (!allowAtPaths && containsPersonalData(value)) {
      problems.push(`${path}: contains an @-mention or email address; keep personal data out of .fieldstation.json`);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanStringsForSecrets(v, `${path}[${i}]`, problems, allowAtPaths));
    return;
  }
  if (isObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      // Allow `@` in repo path globs (e.g. `packages/@scope/**`, `app/@modal/**`), while still scanning them for secrets.
      const isGlobPathField = k === 'paths' && (path.startsWith('config.policies[') || path.startsWith('config.ciConfig['));
      scanStringsForSecrets(v, `${path}.${k}`, problems, isGlobPathField);
    }
  }
}

/** Validates an untrusted `.fieldstation.json` value. Throws with all problems when invalid. */
export function parseFieldstationConfig(raw: unknown): FieldstationConfig {
  const problems: string[] = [];
  if (!isObject(raw)) {
    throw new Error('invalid .fieldstation.json:\nexpected a JSON object');
  }

  if ('roster' in raw) {
    problems.push('roster: personal roster PII must not be stored in .fieldstation.json; supply roster externally via --governed');
  }
  for (const k of Object.keys(raw)) {
    if (k !== 'roster' && !ALLOWED_TOP_KEYS.has(k)) {
      problems.push(`${k}: unexpected field`);
    }
  }

  const version = typeof raw.version === 'string' && raw.version.trim() !== '' ? raw.version : '';
  if (version === '') problems.push('version: expected a non-empty string');

  const policies: ConfigPolicy[] = [];
  if (raw.policies !== undefined) {
    if (!Array.isArray(raw.policies)) {
      problems.push('policies: expected an array');
    } else {
      raw.policies.forEach((entry, i) => {
        const at = `policies[${i}]`;
        if (!isObject(entry)) {
          problems.push(`${at}: expected an object`);
          return;
        }
        for (const k of Object.keys(entry)) {
          if (!ALLOWED_POLICY_KEYS.has(k)) problems.push(`${at}.${k}: unexpected field`);
        }
        const id = typeof entry.id === 'string' ? entry.id : '';
        if (id === '') problems.push(`${at}.id: expected a non-empty string`);
        const pVersion = entry.version === undefined ? undefined : typeof entry.version === 'string' && entry.version !== '' ? entry.version : null;
        if (pVersion === null) problems.push(`${at}.version: expected a non-empty string`);
        const risk = typeof entry.risk === 'string' && (RISK_TIERS as readonly string[]).includes(entry.risk) ? (entry.risk as RiskTier) : null;
        if (risk === null) problems.push(`${at}.risk: expected one of ${RISK_TIERS.join(', ')}`);
        const paths = Array.isArray(entry.paths) ? entry.paths : null;
        if (paths === null || paths.length === 0 || !paths.every((p) => typeof p === 'string')) {
          problems.push(`${at}.paths: expected a non-empty array of path globs`);
        }
        const text = typeof entry.text === 'string' && entry.text.trim() !== '' ? entry.text : '';
        if (text === '') problems.push(`${at}.text: expected a non-empty string`);
        const depth =
          entry.depth === undefined
            ? undefined
            : typeof entry.depth === 'string' && (REVIEW_DEPTHS as readonly string[]).includes(entry.depth)
              ? (entry.depth as ReviewDepth)
              : null;
        if (depth === null) problems.push(`${at}.depth: expected one of ${REVIEW_DEPTHS.join(', ')}`);
        const guidance =
          entry.guidance === undefined ? undefined : typeof entry.guidance === 'string' && entry.guidance.trim() !== '' ? entry.guidance : null;
        if (guidance === null) problems.push(`${at}.guidance: expected a non-empty string`);

        if (id !== '' && risk !== null && paths !== null && text !== '' && pVersion !== null && depth !== null && guidance !== null) {
          policies.push({
            id,
            risk,
            paths: paths as readonly string[],
            text,
            ...(pVersion !== undefined ? { version: pVersion } : {}),
            ...(depth !== undefined ? { depth } : {}),
            ...(guidance !== undefined ? { guidance } : {}),
          });
        }
      });
    }
  }

  let profiles: Record<string, LocalVerifyProfile> | undefined;
  if (raw.profiles !== undefined) {
    if (!isObject(raw.profiles)) {
      problems.push('profiles: expected an object mapping profile names to settings');
    } else {
      profiles = Object.create(null) as Record<string, LocalVerifyProfile>;
      for (const [name, p] of Object.entries(raw.profiles)) {
        const at = `profiles.${name}`;
        if (RESERVED_KEYS.has(name) || !/^[A-Za-z0-9._-]+$/.test(name)) {
          problems.push(`${at}: profile name must be letters, digits, '.', '_', or '-' and not a reserved property name`);
          continue;
        }
        if (!isObject(p)) {
          problems.push(`${at}: expected an object`);
          continue;
        }
        for (const k of Object.keys(p)) {
          if (!ALLOWED_PROFILE_KEYS.has(k)) problems.push(`${at}.${k}: unexpected field`);
        }
        const origin = validateOrigin(p.origin, `${at}.origin`, problems);
        const depth =
          p.depth === undefined
            ? undefined
            : typeof p.depth === 'string' && (REVIEW_DEPTHS as readonly string[]).includes(p.depth)
              ? (p.depth as ReviewDepth)
              : null;
        if (depth === null) problems.push(`${at}.depth: expected one of ${REVIEW_DEPTHS.join(', ')}`);
        const buildMetaTag =
          p.buildMetaTag === undefined
            ? undefined
            : typeof p.buildMetaTag === 'string' && p.buildMetaTag.trim() !== ''
              ? p.buildMetaTag.trim()
              : null;
        if (buildMetaTag === null) problems.push(`${at}.buildMetaTag: expected a non-empty string`);
        const formLogin =
          p.formLogin === undefined
            ? undefined
            : validateFormLoginConfig(p.formLogin, origin, `${at}.formLogin`, problems);

        let allowedPreviewHosts: string[] | undefined | null = undefined;
        if (p.allowedPreviewHosts !== undefined) {
          if (
            !Array.isArray(p.allowedPreviewHosts) ||
            p.allowedPreviewHosts.length === 0 ||
            p.allowedPreviewHosts.length > MAX_ALLOWED_PREVIEW_HOSTS
          ) {
            problems.push(
              `${at}.allowedPreviewHosts: expected a non-empty array of 1..${MAX_ALLOWED_PREVIEW_HOSTS} host patterns`,
            );
            allowedPreviewHosts = null;
          } else {
            const parsedHosts: string[] = [];
            let allValid = true;
            p.allowedPreviewHosts.forEach((entry, idx) => {
              if (typeof entry !== 'string') {
                problems.push(`${at}.allowedPreviewHosts[${idx}]: expected a host pattern string`);
                allValid = false;
                return;
              }
              const normalized = validatePreviewHostPattern(entry);
              if (normalized === null) {
                const safeEntry =
                  containsSecret(entry) || containsPersonalData(entry)
                    ? '<redacted>'
                    : JSON.stringify(entry.replace(/[\x00-\x1f\x7f]/g, ''));
                problems.push(
                  `${at}.allowedPreviewHosts[${idx}]: invalid host pattern ${safeEntry} (expected an exact non-loopback host or *.suffix.tld with at least two suffix labels)`,
                );
                allValid = false;
                return;
              }
              if (!parsedHosts.includes(normalized)) parsedHosts.push(normalized);
            });
            allowedPreviewHosts = allValid ? parsedHosts : null;
          }
        }

        const environment =
          p.environment === undefined
            ? undefined
            : typeof p.environment === 'string' &&
                p.environment.trim().length > 0 &&
                p.environment.trim().length <= 100 &&
                !/[\x00-\x1f\x7f]/.test(p.environment)
              ? p.environment.trim()
              : null;
        if (environment === null) {
          problems.push(`${at}.environment: expected a non-empty string (up to 100 chars, no control characters)`);
        }

        if (
          origin !== '' &&
          depth !== null &&
          buildMetaTag !== null &&
          formLogin !== null &&
          allowedPreviewHosts !== null &&
          environment !== null
        ) {
          profiles[name] = {
            origin,
            ...(depth !== undefined ? { depth } : {}),
            ...(buildMetaTag !== undefined ? { buildMetaTag } : {}),
            ...(formLogin !== undefined ? { formLogin } : {}),
            ...(allowedPreviewHosts !== undefined ? { allowedPreviewHosts } : {}),
            ...(environment !== undefined ? { environment } : {}),
          };
        }
      }
    }
  }

  // Scan all strings across the config for secrets or PII/@-mentions.
  scanStringsForSecrets(raw, 'config', problems);

  const candidate: FieldstationConfig = {
    version,
    policies,
    sufficiencyRules: (raw.sufficiencyRules ?? []) as Governance['sufficiencyRules'],
    authorizationRules: (raw.authorizationRules ?? []) as Governance['authorizationRules'],
    trustRules: (raw.trustRules ?? []) as Governance['trustRules'],
    ciConfig: (raw.ciConfig ?? []) as Governance['ciConfig'],
    aiApps: (raw.aiApps ?? []) as Governance['aiApps'],
    automationApps: (raw.automationApps ?? []) as Governance['automationApps'],
    prompterSources: (raw.prompterSources ?? []) as Governance['prompterSources'],
    ...(raw.claims !== undefined ? { claims: raw.claims as NonNullable<Governance['claims']> } : {}),
    ...(profiles !== undefined ? { profiles } : {}),
  };

  // Validate compiled Governance against `@fieldstationsh/core`'s validator (globs, IDs, rules, claims).
  if (version !== '') {
    const compiled = compileConfigToGovernance(candidate);
    const checked = validateCollectedInput({
      change: { host: 'github.com', owner: 'o', repo: 'r', number: 1 },
      tenant: { id: 't', governed: compiled },
      steps: [],
    });
    if (!checked.ok) {
      for (const p of checked.problems) problems.push(p.replace(/^tenant\.governed\.?/, ''));
    }
  }

  if (problems.length > 0) {
    throw new Error(`invalid .fieldstation.json:\n${problems.join('\n')}`);
  }
  return candidate;
}

/** Reads and validates a `.fieldstation.json` file from disk. */
export function readFieldstationConfig(path: string): FieldstationConfig {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  try {
    return parseFieldstationConfig(raw);
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(`${path}: ${detail}`);
  }
}

/**
 * Compiles a validated `.fieldstation.json` config into `@fieldstationsh/core`'s
 * `Governance` structure. Optional `rosterOverlay` comes from an external file,
 * never from the repo config itself.
 */
export function compileConfigToGovernance(
  config: FieldstationConfig,
  rosterOverlay: Governance['roster'] = [],
): Governance {
  const policies: Policy[] = config.policies.map((p) => ({
    id: p.id,
    version: p.version ?? config.version,
    selector: { paths: p.paths },
    text: p.text,
  }));
  return {
    ...noGovernedInputs,
    version: config.version,
    approval: 'operator-supplied',
    roster: rosterOverlay,
    aiApps: config.aiApps,
    automationApps: config.automationApps,
    prompterSources: config.prompterSources,
    authorizationRules: config.authorizationRules,
    sufficiencyRules: config.sufficiencyRules,
    policies,
    trustRules: config.trustRules,
    ciConfig: config.ciConfig,
    ...(config.claims !== undefined ? { claims: config.claims } : {}),
  };
}

/**
 * Merges a repo `.fieldstation.json` config with an external `--governed` file
 * (which carries the tenant's personal `roster` and optional tenant-wide rules).
 * External `--governed` rules take precedence on matching IDs so a repo PR
 * cannot shadow or weaken externally mandated tenant governance.
 */
export function mergeGovernedWithConfig(config: FieldstationConfig, external: Governance): Governance {
  const fromConfig = compileConfigToGovernance(config, external.roster);
  const mergeById = <T extends { readonly id: string }>(primary: readonly T[], secondary: readonly T[]): T[] => {
    const seen = new Set(primary.map((x) => x.id));
    return [...primary, ...secondary.filter((x) => !seen.has(x.id))];
  };
  const mergeStrings = (a: readonly string[], b: readonly string[]) => [...new Set([...a, ...b])];
  const claims = external.claims ?? fromConfig.claims;
  return {
    version: external.version === noGovernedInputs.version ? fromConfig.version : `${fromConfig.version}+${external.version}`,
    approval: 'operator-supplied',
    roster: external.roster,
    aiApps: mergeStrings(external.aiApps, fromConfig.aiApps),
    automationApps: mergeStrings(external.automationApps, fromConfig.automationApps),
    prompterSources: mergeStrings(external.prompterSources, fromConfig.prompterSources),
    authorizationRules: mergeById(external.authorizationRules, fromConfig.authorizationRules),
    sufficiencyRules: mergeById(external.sufficiencyRules, fromConfig.sufficiencyRules),
    policies: mergeById(external.policies, fromConfig.policies),
    trustRules: mergeById(external.trustRules, fromConfig.trustRules),
    ciConfig: mergeById(external.ciConfig, fromConfig.ciConfig),
    ...(claims !== undefined ? { claims } : {}),
  };
}
