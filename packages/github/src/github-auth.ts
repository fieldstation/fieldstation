// GitHub token resolution and PR reference parsing.
// Tokens are read transiently from FIELDSTATION_GITHUB_TOKEN_HELPER, GITHUB_TOKEN,
// or `gh auth token` and never persisted or written to ledgers or logs.

import { execFileSync } from 'node:child_process';
import { basename, isAbsolute } from 'node:path';

import type { ChangeId } from '@fieldstationsh/core';

export const GITHUB_TOKEN_HELPER_ENV_VAR = 'FIELDSTATION_GITHUB_TOKEN_HELPER' as const;
export const GITHUB_TOKEN_HELPER_SCHEMA = 'fieldstation-token-helper/1' as const;
const TOKEN_HELPER_TIMEOUT_MS = 60_000;

export type GhTokenReader = () => string;
export type TokenHelperRunner = (helperPath: string, stdin: string) => string;

const SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const PR_REF = /^([^/\s]+)\/([^#\s]+)#([1-9]\d{0,14})$/;

/**
 * Resolves a GitHub token from an optional user-presence helper
 * (`FIELDSTATION_GITHUB_TOKEN_HELPER`), `env.GITHUB_TOKEN`, or `gh auth token`.
 * Fails closed when `FIELDSTATION_GITHUB_TOKEN_HELPER` is configured and invalid
 * or fails, never silently falling back to ambient tokens.
 * Never stores or logs the token.
 */
export function resolveGitHubToken(
  env: Readonly<Record<string, string | undefined>> = process.env,
  readGhToken: GhTokenReader = defaultReadGhToken,
  runTokenHelper: TokenHelperRunner = defaultRunTokenHelper,
): string {
  const rawHelper = env[GITHUB_TOKEN_HELPER_ENV_VAR];
  if (rawHelper !== undefined && rawHelper.trim().length > 0) {
    const helperPath = rawHelper.trim();
    if (/[\x00-\x1f\x7f]/.test(helperPath) || !isAbsolute(helperPath)) {
      throw new Error(
        `${GITHUB_TOKEN_HELPER_ENV_VAR} must be an absolute path to an executable token helper.`,
      );
    }
    let rawOut: string;
    try {
      rawOut = runTokenHelper(
        helperPath,
        `${JSON.stringify({ schema: GITHUB_TOKEN_HELPER_SCHEMA, action: 'get-github-token' })}\n`,
      );
    } catch (e) {
      const code = (e as NodeJS.ErrnoException | null)?.code;
      const reason = code === 'ENOENT' || code === 'EACCES' || code === 'ETIMEDOUT' ? ` (${code})` : '';
      throw new Error(
        `GitHub token helper ${basename(helperPath)} failed${reason}. Approve the user-presence prompt or check ${GITHUB_TOKEN_HELPER_ENV_VAR}.`,
      );
    }
    const token = parseTokenHelperOutput(rawOut, basename(helperPath));
    if (token.length === 0) {
      throw new Error(
        `GitHub token helper ${basename(helperPath)} returned an empty token; refusing to fall back to ambient tokens.`,
      );
    }
    return token;
  }

  const fromEnv = env.GITHUB_TOKEN?.trim();
  if (fromEnv !== undefined && fromEnv.length > 0) return fromEnv;
  try {
    const fromGh = readGhToken().trim();
    if (fromGh.length > 0) return fromGh;
  } catch {
    // Fall through to the operator-facing error below.
  }
  throw new Error('GitHub token not found. Set GITHUB_TOKEN or authenticate with `gh auth login`; Fieldstation never stores tokens.');
}

function parseTokenHelperOutput(stdout: string, helperName: string): string {
  const trimmed = stdout.trim();
  if (trimmed.length === 0) return '';
  let candidate: string;
  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed) as unknown;
    } catch {
      throw new Error(
        `GitHub token helper ${helperName} returned malformed JSON (expected ${GITHUB_TOKEN_HELPER_SCHEMA}).`,
      );
    }
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      Array.isArray(parsed) ||
      (parsed as { schema?: unknown }).schema !== GITHUB_TOKEN_HELPER_SCHEMA ||
      typeof (parsed as { token?: unknown }).token !== 'string' ||
      (parsed as { token: string }).token.trim().length === 0
    ) {
      throw new Error(
        `GitHub token helper ${helperName} returned a malformed ${GITHUB_TOKEN_HELPER_SCHEMA} payload.`,
      );
    }
    candidate = (parsed as { token: string }).token.trim();
  } else {
    candidate = trimmed;
  }
  if (/[\s\x00-\x1f\x7f]/.test(candidate)) {
    throw new Error(
      `GitHub token helper ${helperName} returned a token containing whitespace or control characters.`,
    );
  }
  return candidate;
}

function defaultRunTokenHelper(helperPath: string, stdin: string): string {
  return execFileSync(helperPath, [], {
    input: stdin,
    encoding: 'utf8',
    stdio: ['pipe', 'pipe', 'pipe'],
    timeout: TOKEN_HELPER_TIMEOUT_MS,
  });
}

function defaultReadGhToken(): string {
  return execFileSync('gh', ['auth', 'token'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

/** Parses `<owner>/<repo>#<number>` into a `ChangeId` on `host` (default `github.com`). */
export function parsePrRef(spec: string, host = 'github.com'): ChangeId {
  const m = PR_REF.exec(spec.trim());
  if (m === null || !SEGMENT.test(host) || !SEGMENT.test(m[1]!) || !SEGMENT.test(m[2]!)) {
    throw new Error(`Invalid PR reference ${JSON.stringify(spec)}; expected <owner>/<repo>#<number>`);
  }
  return { host, owner: m[1]!, repo: m[2]!, number: Number(m[3]) };
}
