// Per-origin CDP `Fetch` auth/header injection and cross-origin cookie stripping
// (lifted from legacy access.ts, hardened with cross-port cookie isolation).
//
// Every request is paused at every hop (redirects and auto-attached OOPIFs included):
// - On an allowlisted origin: injects `Authorization: Basic ...` (unless the page
//   already set its own `Authorization`) and configured custom headers.
// - On any other origin: injects NOTHING and strips any `Cookie` header (preventing
//   even RFC 6265 same-host different-port cookie leakage).

export interface SessionCookie {
  readonly name: string;
  readonly value: string;
  readonly url: string;
  readonly httpOnly?: boolean;
  readonly secure?: boolean;
  readonly sameSite?: "Strict" | "Lax" | "None";
  /** Optional UTC Unix timestamp (seconds) when this cookie expires (omitted for session cookies). */
  readonly expires?: number;
}

/** Origin-scoped browser web storage (localStorage / sessionStorage) captured for an allowlisted origin. */
export interface OriginStorageEntry {
  readonly origin: string;
  readonly localStorage?: Readonly<Record<string, string>>;
  readonly sessionStorage?: Readonly<Record<string, string>>;
}

/** Credentials for a declarative HTML form sign-in step (stored strictly in OS keyring). */
export interface FormLoginCredentials {
  readonly username: string;
  readonly password: string;
  /** Optional Base32 RFC 6238 TOTP secret seed (6-digit SHA-1, 30s period). */
  readonly totpSecret?: string;
  /** Optional extra form field values keyed by logical field name. */
  readonly extraFields?: Readonly<Record<string, string>>;
}

/** Basic auth, custom headers, session cookies, origin-scoped web storage, and form-login secrets for allowlisted origins. */
export interface AccessSettings {
  readonly basicAuth?: { readonly username: string; readonly password: string };
  readonly headers?: Readonly<Record<string, string>>;
  readonly cookies?: readonly SessionCookie[];
  readonly storage?: readonly OriginStorageEntry[];
  readonly formLogin?: FormLoginCredentials;
}

export interface HeaderEntry {
  readonly name: string;
  readonly value: string;
}

/** Minimal CDP interface required by `AccessController`. */
export interface FetchCdpClient {
  send(method: string, params?: Record<string, unknown>, sessionId?: string): Promise<unknown>;
  on(
    method: string,
    listener: (params: Record<string, unknown>, sessionId?: string) => void,
    sessionId?: string,
  ): void;
}

import { sessionSecrets, tokenPieces } from "./secrets.ts";

/** Returns all secret values carried by `access` so the `Redactor` scrubs them everywhere. */
export function accessSecrets(access: AccessSettings): string[] {
  const out: string[] = [];
  if (access.basicAuth !== undefined) {
    out.push(access.basicAuth.password, basicToken(access.basicAuth));
  }
  for (const val of Object.values(access.headers ?? {})) {
    if (val !== "") {
      out.push(val);
      for (const piece of tokenPieces(val)) out.push(piece);
    }
  }
  for (const c of access.cookies ?? []) {
    if (c.value !== "") out.push(c.value);
  }
  if (access.storage !== undefined && access.storage.length > 0) {
    const origins = access.storage.map((entry) => ({
      localStorage: [
        ...Object.entries(entry.localStorage ?? {}).map(([name, value]) => ({ name, value })),
        ...Object.entries(entry.sessionStorage ?? {}).map(([name, value]) => ({ name, value })),
      ],
    }));
    for (const secret of sessionSecrets({ cookies: [], origins })) {
      out.push(secret);
    }
    // Also harvest opaque high-entropy token strings (e.g. PKCE verifiers, base64url refresh tokens)
    // stored directly or nested inside JSON in captured web storage.
    const collectOpaqueTokens = (val: unknown, depth = 0): void => {
      if (depth > 16) return;
      if (typeof val === "string") {
        const trimmed = val.trim();
        if ((trimmed.startsWith("{") || trimmed.startsWith("[")) && trimmed.length <= 65_536) {
          try {
            collectOpaqueTokens(JSON.parse(trimmed), depth + 1);
            return;
          } catch {
            // not JSON
          }
        }
        if (
          trimmed.length >= 20 &&
          !/\s/.test(trimmed) &&
          !/^https?:\/\//i.test(trimmed) &&
          /[A-Za-z]/.test(trimmed) &&
          /[0-9]/.test(trimmed)
        ) {
          out.push(trimmed);
        }
        return;
      }
      if (Array.isArray(val)) {
        for (const item of val) collectOpaqueTokens(item, depth + 1);
      } else if (typeof val === "object" && val !== null) {
        for (const item of Object.values(val)) collectOpaqueTokens(item, depth + 1);
      }
    };
    for (const entry of access.storage) {
      for (const v of Object.values(entry.localStorage ?? {})) collectOpaqueTokens(v);
      for (const v of Object.values(entry.sessionStorage ?? {})) collectOpaqueTokens(v);
    }
  }
  if (access.formLogin !== undefined) {
    if (access.formLogin.password !== "") out.push(access.formLogin.password);
    if (access.formLogin.totpSecret !== undefined && access.formLogin.totpSecret !== "") {
      out.push(access.formLogin.totpSecret);
    }
    for (const val of Object.values(access.formLogin.extraFields ?? {})) {
      if (val !== "") {
        out.push(val);
        for (const piece of tokenPieces(val)) out.push(piece);
      }
    }
  }
  return out;
}

/** Counts distinct hidden credential items (basic auth, secret headers, cookies, storage, formLogin) configured. */
export function countHiddenCredentials(access: AccessSettings | undefined): number {
  if (access === undefined) return 0;
  let count = 0;
  if (access.basicAuth !== undefined) count += 1;
  count += Object.keys(access.headers ?? {}).length;
  if ((access.cookies?.length ?? 0) > 0) count += 1;
  const hasStorage = (access.storage ?? []).some(
    (s) =>
      Object.keys(s.localStorage ?? {}).length > 0 ||
      Object.keys(s.sessionStorage ?? {}).length > 0,
  );
  if (hasStorage) count += 1;
  if (access.formLogin !== undefined) count += 1;
  return count;
}

export function normalizeOrigin(raw: string): string {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "null";
    return u.origin;
  } catch {
    return "null";
  }
}

/** Applies per-origin auth/headers and cross-origin cookie stripping over CDP `Fetch`. */
export class AccessController {
  readonly #origins: ReadonlySet<string>;
  readonly #hostnames: ReadonlySet<string>;
  readonly #add: readonly HeaderEntry[];
  readonly #authorization: string | null;
  readonly #stripCrossOriginCookies: boolean;
  readonly basicAuth: boolean;
  readonly hiddenCredentialCount: number;

  constructor(
    settings: AccessSettings,
    origins: readonly string[],
    options: { readonly stripCrossOriginCookies?: boolean } = {},
  ) {
    const normalized = origins.map(normalizeOrigin).filter((o) => o !== "null");
    this.#origins = new Set(normalized);
    this.#hostnames = new Set(
      normalized
        .map((o) => {
          try {
            return new URL(o).hostname.toLowerCase();
          } catch {
            return "";
          }
        })
        .filter((h) => h !== ""),
    );
    this.#add = Object.entries(settings.headers ?? {}).map(([name, value]) => ({
      name,
      value,
    }));
    this.#authorization =
      settings.basicAuth === undefined
        ? null
        : `Basic ${basicToken(settings.basicAuth)}`;
    this.basicAuth = settings.basicAuth !== undefined;
    this.#stripCrossOriginCookies = options.stripCrossOriginCookies ?? true;
    this.hiddenCredentialCount = countHiddenCredentials(settings);
  }

  get origins(): ReadonlySet<string> {
    return this.#origins;
  }

  isAllowedOrigin(url: string): boolean {
    return this.#origins.has(normalizeOrigin(url));
  }

  #sharesAllowedHostname(url: string): boolean {
    try {
      const u = new URL(url);
      if (u.protocol !== "http:" && u.protocol !== "https:") return false;
      return this.#hostnames.has(u.hostname.toLowerCase());
    } catch {
      return false;
    }
  }

  /**
   * Computes headers for one request hop:
   * - On an allowlisted origin: injects Basic auth (if no page `Authorization`) + custom headers.
   * - On any other origin: strips configured custom secret headers, injected `Authorization`,
   *   and `Cookie` (preventing redirect header leakage and same-host cross-port cookie leakage).
   */
  headersFor(
    url: string,
    given: Readonly<Record<string, string>>,
  ): HeaderEntry[] | null {
    if (!this.isAllowedOrigin(url)) {
      const stripNames = new Set(this.#add.map((h) => h.name.toLowerCase()));
      if (this.#authorization !== null) stripNames.add("authorization");
      if (this.#stripCrossOriginCookies) stripNames.add("cookie");
      const hasStripped = Object.keys(given).some((k) => stripNames.has(k.toLowerCase()));
      if (!hasStripped) return null;
      return Object.entries(given)
        .filter(([name]) => !stripNames.has(name.toLowerCase()))
        .map(([name, value]) => ({ name, value }));
    }

    const replaced = new Set(this.#add.map((h) => h.name.toLowerCase()));
    const headers = Object.entries(given)
      .filter(([name]) => !replaced.has(name.toLowerCase()))
      .map(([name, value]) => ({ name, value }));
    if (
      this.#authorization !== null &&
      !headers.some((h) => h.name.toLowerCase() === "authorization")
    ) {
      headers.push({ name: "Authorization", value: this.#authorization });
    }
    headers.push(...this.#add);
    return headers;
  }

  /**
   * Attaches CDP `Fetch` interception to `sessionId` and recursively auto-attaches
   * child OOPIF targets with `waitForDebuggerOnStart: true` (failing closed if
   * `Fetch.enable` fails so no child frame executes unguarded).
   */
  async attachToCdp(cdp: FetchCdpClient, sessionId: string): Promise<void> {
    cdp.on(
      "Fetch.requestPaused",
      (params, sid) => {
        void this.#handlePaused(cdp, params, sid ?? sessionId);
      },
      "*",
    );

    cdp.on(
      "Target.attachedToTarget",
      (params) => {
        const childSid = typeof params.sessionId === "string" ? params.sessionId : undefined;
        if (childSid === undefined) return;
        void (async () => {
          try {
            // Nested OOPIFs support Target.setAutoAttach; dedicated workers may not, so ignore only that call.
            await cdp
              .send(
                "Target.setAutoAttach",
                { autoAttach: true, waitForDebuggerOnStart: true, flatten: true },
                childSid,
              )
              .catch(() => {});
            await cdp.send(
              "Fetch.enable",
              { patterns: [{ urlPattern: "*", requestStage: "Request" }] },
              childSid,
            );
            // Only resume child target after Fetch interception is confirmed active (fail closed).
            await cdp.send("Runtime.runIfWaitingForDebugger", {}, childSid);
          } catch {
            // Do not resume an unguarded child target if Fetch.enable failed.
          }
        })();
      },
      "*",
    );

    await cdp.send(
      "Target.setAutoAttach",
      { autoAttach: true, waitForDebuggerOnStart: true, flatten: true },
      sessionId,
    );
    await cdp.send(
      "Fetch.enable",
      { patterns: [{ urlPattern: "*", requestStage: "Request" }] },
      sessionId,
    );
  }

  async #handlePaused(
    cdp: FetchCdpClient,
    params: Record<string, unknown>,
    sessionId: string,
  ): Promise<void> {
    const requestId = typeof params.requestId === "string" ? params.requestId : "";
    const req = params.request as { url?: unknown; headers?: unknown } | undefined;
    if (requestId === "" || typeof req?.url !== "string") return;
    const rawHeaders =
      typeof req.headers === "object" && req.headers !== null
        ? (req.headers as Record<string, string>)
        : {};
    let headers = this.headersFor(req.url, rawHeaders);
    // In real Chromium CDP `Fetch.continueRequest`, merely omitting `Cookie` from `headers`
    // allows Chromium's network service to re-attach cookies from the cookie jar on same-host
    // different-port (or cross-scheme) requests (RFC 6265). Explicitly passing an empty
    // `Cookie` header overrides the cookie jar and prevents any cookie bytes from leaking.
    if (!this.isAllowedOrigin(req.url) && this.#stripCrossOriginCookies) {
      const hadCookie = Object.keys(rawHeaders).some((k) => k.toLowerCase() === "cookie");
      if (hadCookie || this.#sharesAllowedHostname(req.url)) {
        const base =
          headers ??
          Object.entries(rawHeaders)
            .filter(([name]) => name.toLowerCase() !== "cookie")
            .map(([name, value]) => ({ name, value }));
        headers = [...base, { name: "Cookie", value: "" }];
      }
    }
    await cdp
      .send(
        "Fetch.continueRequest",
        headers === null ? { requestId } : { requestId, headers },
        sessionId,
      )
      .catch(() => {});
  }
}

function basicToken(basic: {
  readonly username: string;
  readonly password: string;
}): string {
  return Buffer.from(`${basic.username}:${basic.password}`, "utf8").toString(
    "base64",
  );
}
