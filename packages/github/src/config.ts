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

/** Optional non-secret local browser verification profile (URL origin + depth/meta tag only). */
export type LocalVerifyProfile = {
  readonly origin: string;
  readonly depth?: ReviewDepth;
  readonly buildMetaTag?: string;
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
const ALLOWED_PROFILE_KEYS = new Set(['origin', 'depth', 'buildMetaTag']);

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

        if (origin !== '' && depth !== null && buildMetaTag !== null) {
          profiles[name] = {
            origin,
            ...(depth !== undefined ? { depth } : {}),
            ...(buildMetaTag !== undefined ? { buildMetaTag } : {}),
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
