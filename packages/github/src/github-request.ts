// The one function that sends collection requests to GitHub. Collection is
// read-only, so it sends a request only when it is exactly `GET` and a path, and
// refuses anything else before any network call.
//
// It doesn't retry, and it doesn't follow redirects: a redirect is recorded as the
// response it is, so a source is never read from a path other than the one logged.

import type { GitHubResponse } from './github-mapping.ts';
import { diffMediaType, isDiffRequest } from './github-mapping.ts';

export const apiRoot = 'https://api.github.com';
export const apiVersion = '2022-11-28';

/** The part of `fetch` the request function uses, so tests can stand in for the network. */
export type Fetch = (
  url: string,
  init: { readonly method: 'GET'; readonly headers: Readonly<Record<string, string>>; readonly redirect: 'manual' },
) => Promise<{ readonly status: number; readonly headers: { get(name: string): string | null }; text(): Promise<string> }>;

/** GitHub refused a request for its rate limit. The run stops: a rate limit says nothing about the PR. */
export class RateLimited extends Error {
  readonly request: string;
  readonly status: number;
  constructor(request: string, status: number, reset: string | null) {
    super(`GitHub's rate limit refused ${request} (HTTP ${status})${reset === null ? '' : `; it resets at ${reset}`}`);
    this.request = request;
    this.status = status;
  }
}

/**
 * Sends one GET request, `GET /path`, and returns its status and body: a diff's text
 * for a diff request, otherwise the parsed JSON, the text when it isn't JSON, or null
 * when empty. No response gives status null. Throws, sending nothing, for any other
 * method or form, and throws `RateLimited` when GitHub refuses for its rate limit.
 */
export async function sendGet(request: string, token: string, fetchFn: Fetch = fetch): Promise<GitHubResponse> {
  const m = /^GET (\/\S*)$/.exec(request);
  if (m === null) throw new Error(`refusing to send ${JSON.stringify(request)}: Fieldstation collector sends only GET requests`);
  if (token === '') throw new Error('refusing to send a request without a token');
  const diff = isDiffRequest(request);
  let response: Awaited<ReturnType<Fetch>>;
  let text: string;
  try {
    response = await fetchFn(`${apiRoot}${m[1]!}`, {
      method: 'GET',
      headers: {
        Accept: diff ? diffMediaType : 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'X-GitHub-Api-Version': apiVersion,
        'User-Agent': 'fieldstation-github',
      },
      redirect: 'manual',
    });
    text = await response.text();
  } catch {
    return { status: null, body: null };
  }
  const { status, headers } = response;
  // A primary limit leaves none remaining; a secondary one says when to retry (GitHub's REST docs, Rate limits).
  if (status === 429 || (status === 403 && (headers.get('x-ratelimit-remaining') === '0' || headers.get('retry-after') !== null))) {
    const reset = headers.get('x-ratelimit-reset');
    throw new RateLimited(request, status, reset === null || !/^\d+$/.test(reset) ? null : new Date(Number(reset) * 1000).toISOString());
  }
  if (diff && status >= 200 && status <= 299) return { status, body: text };
  const trimmed = text.trim();
  if (trimmed === '') return { status, body: null };
  try {
    return { status, body: JSON.parse(trimmed) as unknown };
  } catch {
    // Not JSON: kept as text, so the mapping stops on its shape rather than reading it as empty.
    return { status, body: text };
  }
}
