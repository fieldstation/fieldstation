// SHA-bound preview deployment URL auto-discovery (`fst verify --auto-url`).
//
// Strictly read-only (uses `sendGet`, GET-only, no redirects):
// 1. Primary source: GitHub Deployments API (`deployments?sha=<40-char-sha>` + latest
//    `deployment_statuses` where `state === "success"` and `environment_url` is set),
//    covering Vercel, Netlify, Render, and GitHub Actions `environment: url:`.
// 2. Secondary fallback (only when Deployments yield 0 allowlisted candidates):
//    head-SHA commit statuses (`target_url`) and latest completed successful check
//    runs (`details_url`), strictly gated by explicit `allowedPreviewHosts` (covering
//    Cloudflare Pages `.pages.dev` without ever scraping PR comments or PR bodies).
//
// Security invariants:
// - Never scrapes PR bodies, PR comments, commit messages, or check-run prose.
// - Requires HTTPS on the default port (443), rejects embedded credentials, secret-
//   or PII-bearing URLs, and hosts outside `allowedHosts`.
// - Fails closed with sanitized, actionable diagnostics on 0 or >1 matching candidates.

import type { ChangeId } from '@fieldstationsh/core';

import {
  containsPersonalData,
  containsSecret,
  matchesAllowedPreviewHost,
  validatePreviewHostPattern,
} from './config.ts';
import { sendGet, type Fetch } from './github-request.ts';

const FULL_SHA_RE = /^[0-9a-f]{40}$/;
const MAX_DEPLOYMENTS_TO_INSPECT = 10;
const ANSI_ESCAPE_RE = /\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const CREDENTIAL_QUERY_OR_HASH_RE =
  /(?:[?&#])(?:token|api[_-]?key|apikey|key|secret|password|passwd|auth|access[_-]?token|id[_-]?token|refresh[_-]?token|jwt|session|session[_-]?id|sid|code|sig|signature|x-vercel-protection-bypass)=/i;
const GITHUB_NON_PREVIEW_HOSTS = new Set(['github.com', 'api.github.com', 'www.github.com']);

export type PreviewUrlSource = 'deployment' | 'status' | 'check-run';

export interface PreviewUrlCandidate {
  readonly url: string;
  readonly origin: string;
  readonly source: PreviewUrlSource;
  readonly environment: string | null;
  readonly label: string;
  /** True when the candidate only matched a wildcard pattern (e.g. `*.vercel.app`) rather than an exact host. */
  readonly matchedByWildcard: boolean;
}

export interface RejectedPreviewOrigin {
  readonly origin: string;
  readonly source: PreviewUrlSource;
  readonly environment: string | null;
  readonly reason: string;
}

export interface DiscoverPreviewUrlOptions {
  readonly change: ChangeId;
  /** Optional 40-char head SHA; when omitted, fetched read-only from the PR endpoint. */
  readonly headSha?: string | null;
  /** Required non-empty list of allowed host patterns (exact host or `*.suffix.tld`). */
  readonly allowedHosts: readonly string[];
  /** Optional case-insensitive GitHub Deployment environment filter. */
  readonly environment?: string;
  readonly token: string;
  readonly fetchFn?: Fetch;
}

export interface DiscoveredPreviewUrl extends PreviewUrlCandidate {
  readonly headSha: string;
}

export class PreviewUrlDiscoveryError extends Error {
  readonly code: 'invalid-config' | 'github-error' | 'not-found' | 'ambiguous';
  readonly headSha: string | null;
  readonly candidates: readonly PreviewUrlCandidate[];
  readonly rejected: readonly RejectedPreviewOrigin[];

  constructor(
    code: PreviewUrlDiscoveryError['code'],
    message: string,
    details: {
      readonly headSha?: string | null;
      readonly candidates?: readonly PreviewUrlCandidate[];
      readonly rejected?: readonly RejectedPreviewOrigin[];
    } = {},
  ) {
    super(message);
    this.name = 'PreviewUrlDiscoveryError';
    this.code = code;
    this.headSha = details.headSha ?? null;
    this.candidates = details.candidates ?? [];
    this.rejected = details.rejected ?? [];
  }
}

function redactForError(value: string): string {
  if (containsSecret(value) || containsPersonalData(value)) return '<redacted>';
  const cleaned = value.replace(ANSI_ESCAPE_RE, '').replace(/[\x00-\x1f\x7f]/g, '');
  return JSON.stringify(cleaned.slice(0, 100));
}

function sanitizeUntrustedLabel(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const cleaned = raw.replace(ANSI_ESCAPE_RE, '').replace(/[\x00-\x1f\x7f]/g, '').trim();
  if (cleaned.length === 0) return fallback;
  if (containsSecret(cleaned) || containsPersonalData(cleaned)) return '<redacted>';
  return cleaned.slice(0, 100);
}

function validateSafePreviewUrl(
  raw: unknown,
): { readonly ok: true; readonly url: URL } | { readonly ok: false; readonly reason: string } {
  if (typeof raw !== 'string') return { ok: false, reason: 'not a string' };
  const trimmed = raw.trim();
  if (trimmed.length === 0 || /[\x00-\x1f\x7f]/.test(trimmed)) {
    return { ok: false, reason: 'empty or contains control characters' };
  }
  if (containsSecret(trimmed)) {
    return { ok: false, reason: 'contains secret-like credential pattern' };
  }
  if (containsPersonalData(trimmed)) {
    return { ok: false, reason: 'contains personal data pattern' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, reason: 'invalid URL' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, reason: `disallowed scheme ${parsed.protocol} (https: required)` };
  }
  if (parsed.port !== '') {
    return { ok: false, reason: `disallowed non-default port ${parsed.port}` };
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return { ok: false, reason: 'contains embedded URL credentials' };
  }
  if (CREDENTIAL_QUERY_OR_HASH_RE.test(`${parsed.search}${parsed.hash}`)) {
    return { ok: false, reason: 'contains credential-like query or fragment parameter' };
  }
  return { ok: true, url: parsed };
}

function parseEpochMs(value: unknown): number {
  if (typeof value !== 'string') return 0;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : 0;
}

function parseNumericId(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

function sanitizeUrlForMessage(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const suffix = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
    return `${parsed.origin}${suffix}`;
  } catch {
    return '<invalid-url>';
  }
}

/**
 * Discovers a single, unambiguous, allowlisted HTTPS preview URL bound to the exact
 * 40-char head commit SHA of `options.change`.
 */
export async function discoverPreviewUrl(
  options: DiscoverPreviewUrlOptions,
): Promise<DiscoveredPreviewUrl> {
  if (!Number.isInteger(options.change.number) || options.change.number <= 0) {
    throw new PreviewUrlDiscoveryError(
      'invalid-config',
      'Invalid PR number for preview URL auto-discovery (expected a positive integer).',
    );
  }
  if (options.allowedHosts.length === 0) {
    throw new PreviewUrlDiscoveryError(
      'invalid-config',
      'Preview URL auto-discovery requires at least one allowed host (configure profiles.<name>.allowedPreviewHosts or an HTTPS profile origin in .fieldstation.json).',
    );
  }
  const normalizedHosts: string[] = [];
  const exactHosts = new Set<string>();
  for (const h of options.allowedHosts) {
    const valid = validatePreviewHostPattern(h);
    if (valid === null) {
      throw new PreviewUrlDiscoveryError(
        'invalid-config',
        `Invalid allowed preview host pattern: ${redactForError(h)}`,
      );
    }
    if (!normalizedHosts.includes(valid)) {
      normalizedHosts.push(valid);
      if (!valid.startsWith('*.')) exactHosts.add(valid);
    }
  }

  let envFilter: string | undefined;
  if (options.environment !== undefined) {
    if (/[\x00-\x1f\x7f]/.test(options.environment) || options.environment.trim().length === 0) {
      throw new PreviewUrlDiscoveryError('invalid-config', 'Invalid --environment filter');
    }
    envFilter = options.environment.trim();
  }
  const envFilterLower = envFilter?.toLowerCase();

  const repoPath = `/repos/${encodeURIComponent(options.change.owner)}/${encodeURIComponent(options.change.repo)}`;

  // 1. Resolve exact 40-char head SHA
  let headSha: string;
  if (options.headSha !== undefined && options.headSha !== null) {
    if (!FULL_SHA_RE.test(options.headSha)) {
      throw new PreviewUrlDiscoveryError(
        'invalid-config',
        `Expected a 40-char lowercase hex head SHA, got ${redactForError(options.headSha)}`,
      );
    }
    headSha = options.headSha;
  } else {
    const prRes = await sendGet(`GET ${repoPath}/pulls/${options.change.number}`, options.token, options.fetchFn);
    if (prRes.status !== 200 || typeof prRes.body !== 'object' || prRes.body === null) {
      throw new PreviewUrlDiscoveryError(
        'github-error',
        `Could not read PR ${options.change.owner}/${options.change.repo}#${options.change.number} from GitHub (HTTP ${prRes.status ?? 'network error'})`,
      );
    }
    const sha = (prRes.body as { head?: { sha?: unknown } }).head?.sha;
    if (typeof sha !== 'string' || !FULL_SHA_RE.test(sha)) {
      throw new PreviewUrlDiscoveryError(
        'github-error',
        `PR ${options.change.owner}/${options.change.repo}#${options.change.number} response did not include a valid 40-char head SHA`,
      );
    }
    headSha = sha;
  }

  const candidates = new Map<string, PreviewUrlCandidate>();
  const rejected: RejectedPreviewOrigin[] = [];

  const considerUrl = (
    rawUrl: unknown,
    source: PreviewUrlSource,
    environment: string | null,
    label: string,
    rejectGitHubHost: boolean,
  ): void => {
    const checked = validateSafePreviewUrl(rawUrl);
    if (!checked.ok) {
      if (typeof rawUrl === 'string' && rawUrl.trim().length > 0) {
        rejected.push({
          origin: '<unsafe-url>',
          source,
          environment,
          reason: checked.reason,
        });
      }
      return;
    }
    const { url } = checked;
    const hostLower = url.hostname.toLowerCase();
    if (rejectGitHubHost && GITHUB_NON_PREVIEW_HOSTS.has(hostLower)) {
      return;
    }
    if (!matchesAllowedPreviewHost(hostLower, normalizedHosts)) {
      rejected.push({
        origin: url.origin,
        source,
        environment,
        reason: 'host not in allowedPreviewHosts',
      });
      return;
    }
    const matchedByWildcard = !exactHosts.has(hostLower);
    if (!candidates.has(url.href)) {
      candidates.set(url.href, {
        url: url.href,
        origin: url.origin,
        source,
        environment,
        label,
        matchedByWildcard,
      });
    }
  };

  // 2. Primary source: GitHub Deployments API strictly bound to `headSha`
  const deploymentsRes = await sendGet(
    `GET ${repoPath}/deployments?sha=${headSha}&per_page=100`,
    options.token,
    options.fetchFn,
  );
  if (deploymentsRes.status === 200 && Array.isArray(deploymentsRes.body)) {
    const matchingDeployments = (deploymentsRes.body as unknown[])
      .filter((d): d is Record<string, unknown> => typeof d === 'object' && d !== null && !Array.isArray(d))
      .filter((d) => d.sha === headSha && typeof d.id === 'number' && Number.isInteger(d.id) && d.id > 0)
      .filter((d) => {
        if (envFilterLower === undefined) return true;
        return typeof d.environment === 'string' && d.environment.trim().toLowerCase() === envFilterLower;
      })
      .sort((a, b) => parseEpochMs(b.created_at) - parseEpochMs(a.created_at) || parseNumericId(b.id) - parseNumericId(a.id))
      .slice(0, MAX_DEPLOYMENTS_TO_INSPECT);

    for (const d of matchingDeployments) {
      const envName =
        typeof d.environment === 'string' && d.environment.trim().length > 0
          ? sanitizeUntrustedLabel(d.environment, `deployment#${d.id}`)
          : null;
      const statusesRes = await sendGet(
        `GET ${repoPath}/deployments/${d.id}/statuses?per_page=100`,
        options.token,
        options.fetchFn,
      );
      if (statusesRes.status !== 200) {
        if (statusesRes.status !== 404 && statusesRes.status !== 403) {
          throw new PreviewUrlDiscoveryError(
            'github-error',
            `Could not query GitHub deployment statuses for deployment #${d.id} (HTTP ${statusesRes.status ?? 'network error'})`,
            { headSha },
          );
        }
        continue;
      }
      if (!Array.isArray(statusesRes.body) || statusesRes.body.length === 0) {
        continue;
      }
      const sortedStatuses = (statusesRes.body as unknown[])
        .filter((s): s is Record<string, unknown> => typeof s === 'object' && s !== null && !Array.isArray(s))
        .sort((a, b) => parseEpochMs(b.created_at) - parseEpochMs(a.created_at) || parseNumericId(b.id) - parseNumericId(a.id));
      const latest = sortedStatuses[0];
      if (latest === undefined || latest.state !== 'success') continue;
      if (typeof latest.environment_url === 'string' && latest.environment_url.trim().length > 0) {
        considerUrl(latest.environment_url, 'deployment', envName, envName ?? `deployment#${d.id}`, false);
      }
    }
  } else if (deploymentsRes.status !== 404 && deploymentsRes.status !== 403) {
    throw new PreviewUrlDiscoveryError(
      'github-error',
      `Could not query GitHub Deployments for ${headSha.slice(0, 7)} (HTTP ${deploymentsRes.status ?? 'network error'})`,
      { headSha },
    );
  }

  // 3. Structured secondary fallback: commit statuses & latest check runs on `headSha`
  //    (ONLY when Deployments yielded 0 allowlisted URLs)
  if (candidates.size === 0) {
    const statusesRes = await sendGet(
      `GET ${repoPath}/commits/${headSha}/statuses?per_page=100`,
      options.token,
      options.fetchFn,
    );
    if (statusesRes.status === 200 && Array.isArray(statusesRes.body)) {
      const sorted = (statusesRes.body as unknown[])
        .filter((s): s is Record<string, unknown> => typeof s === 'object' && s !== null && !Array.isArray(s))
        .sort((a, b) => parseEpochMs(b.created_at) - parseEpochMs(a.created_at) || parseNumericId(b.id) - parseNumericId(a.id));
      const seenContexts = new Set<string>();
      for (const st of sorted) {
        const rawCtx = typeof st.context === 'string' ? st.context.trim() : '';
        if (rawCtx === '' || seenContexts.has(rawCtx)) continue;
        seenContexts.add(rawCtx);
        if (st.state !== 'success') continue;
        if (envFilterLower !== undefined && rawCtx.toLowerCase() !== envFilterLower) continue;
        considerUrl(st.target_url, 'status', null, sanitizeUntrustedLabel(rawCtx, 'status'), true);
      }
    } else if (statusesRes.status !== 404 && statusesRes.status !== 403) {
      throw new PreviewUrlDiscoveryError(
        'github-error',
        `Could not query GitHub commit statuses for ${headSha.slice(0, 7)} (HTTP ${statusesRes.status ?? 'network error'})`,
        { headSha },
      );
    }

    const checksRes = await sendGet(
      `GET ${repoPath}/commits/${headSha}/check-runs?filter=latest&per_page=100`,
      options.token,
      options.fetchFn,
    );
    if (
      checksRes.status === 200 &&
      typeof checksRes.body === 'object' &&
      checksRes.body !== null &&
      Array.isArray((checksRes.body as { check_runs?: unknown }).check_runs)
    ) {
      const sortedRuns = ((checksRes.body as { check_runs: unknown[] }).check_runs)
        .filter((c): c is Record<string, unknown> => typeof c === 'object' && c !== null && !Array.isArray(c))
        .filter((c) => c.head_sha === headSha)
        .sort(
          (a, b) =>
            (parseEpochMs(b.completed_at) || parseEpochMs(b.started_at)) -
              (parseEpochMs(a.completed_at) || parseEpochMs(a.started_at)) ||
            parseNumericId(b.id) - parseNumericId(a.id),
        );
      const seenNames = new Set<string>();
      for (const run of sortedRuns) {
        const rawName = typeof run.name === 'string' ? run.name.trim() : '';
        const dedupeKey = rawName.toLowerCase();
        if (dedupeKey !== '') {
          if (seenNames.has(dedupeKey)) continue;
          seenNames.add(dedupeKey);
        }
        if (run.status !== 'completed' || run.conclusion !== 'success') continue;
        if (envFilterLower !== undefined && dedupeKey !== envFilterLower) continue;
        considerUrl(run.details_url, 'check-run', null, sanitizeUntrustedLabel(rawName, 'check-run'), true);
      }
    } else if (checksRes.status !== 404 && checksRes.status !== 403) {
      throw new PreviewUrlDiscoveryError(
        'github-error',
        `Could not query GitHub check runs for ${headSha.slice(0, 7)} (HTTP ${checksRes.status ?? 'network error'})`,
        { headSha },
      );
    }
  }

  const found = [...candidates.values()].sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));

  if (found.length === 1) {
    return { ...found[0]!, headSha };
  }

  if (found.length === 0) {
    const envNote = envFilter !== undefined ? ` in environment ${redactForError(envFilter)}` : '';
    const uniqueRejected = [...new Map(rejected.map((r) => [`${r.origin}:${r.reason}`, r])).values()];
    const rejectedHint =
      uniqueRejected.length > 0
        ? ` Ignored candidates: ${uniqueRejected.map((r) => `${r.origin} (${r.reason})`).join(', ')}.`
        : '';
    throw new PreviewUrlDiscoveryError(
      'not-found',
      `No allowlisted active HTTPS preview URL found for ${options.change.owner}/${options.change.repo}#${options.change.number} at ${headSha.slice(0, 7)}${envNote} (allowedPreviewHosts: ${normalizedHosts.join(', ')}).${rejectedHint} Pass --url <http(s)://...> explicitly or update allowedPreviewHosts in .fieldstation.json.`,
      { headSha, candidates: [], rejected: uniqueRejected },
    );
  }

  const list = found
    .map((c) => `${sanitizeUrlForMessage(c.url)} [${c.source}${c.environment ? `:${c.environment}` : `:${c.label}`}]`)
    .join(', ');
  throw new PreviewUrlDiscoveryError(
    'ambiguous',
    `Multiple active preview URLs matched ${options.change.owner}/${options.change.repo}#${options.change.number} at ${headSha.slice(0, 7)}: ${list}. Disambiguate with --environment <name> or pass --url <http(s)://...> explicitly.`,
    { headSha, candidates: found, rejected },
  );
}
