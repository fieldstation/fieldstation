// GitHub token resolution and PR reference parsing.
// Tokens are read transiently from GITHUB_TOKEN or `gh auth token` and never
// persisted or written to ledgers or logs.

import { execFileSync } from 'node:child_process';

import type { ChangeId } from '@fieldstationsh/core';

export type GhTokenReader = () => string;

const SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const PR_REF = /^([^/\s]+)\/([^#\s]+)#([1-9]\d{0,14})$/;

/**
 * Resolves a GitHub token from `env.GITHUB_TOKEN`, falling back to `gh auth token`.
 * Never stores or logs the token.
 */
export function resolveGitHubToken(
  env: Readonly<Record<string, string | undefined>> = process.env,
  readGhToken: GhTokenReader = defaultReadGhToken,
): string {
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
