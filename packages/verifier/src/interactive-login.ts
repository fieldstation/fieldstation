// Interactive human SSO / MFA / Cloudflare Access session capture.
//
// Preserves Fieldstation's separation of execution and authority:
// 1. Launches a visible local Chromium window in a fresh temporary profile so the
//    human completes SSO, MFA, WebAuthn, or Cloudflare Access challenges directly.
// 2. Waits until the human confirms sign-in (or an optional allowlisted post-login
//    URL/selector matches), then verifies the browser landed on an allowlisted origin.
// 3. Captures ONLY origin-scoped cookies (stored host-only on allowlisted origins)
//    and bounded origin-scoped localStorage/sessionStorage with explicit expiry metadata.
// 4. Closes the visible window (destroying the temp profile) on completion, error,
//    or Ctrl+C so subsequent `fst verify` / `fst retest` runs execute headless and
//    credential-blind.

import { isIP } from "node:net";
import { createInterface } from "node:readline";
import type { Readable } from "node:stream";

import {
  countHiddenCredentials,
  normalizeOrigin,
  type OriginStorageEntry,
  type SessionCookie,
} from "./harness/access.ts";
import { matchesPostLoginUrl } from "./form-login.ts";
import type { CdpTransport } from "./harness/cdp-transport.ts";
import { Redactor, credentialNamed, tokenPieces } from "./harness/secrets.ts";
import {
  MAX_KEYRING_PAYLOAD_BYTES,
  validateKeyringAccessSettings,
  type KeyringAccessSettings,
} from "./keyring.ts";

const DEFAULT_LOGIN_TIMEOUT_MS = 5 * 60_000;
const DEFAULT_POLL_INTERVAL_MS = 500;
const DURATION_PATTERN = /^(\d+)([smhd])$/i;
const MIN_DURATION_SECONDS = 10;
const MAX_TTL_SECONDS = 30 * 24 * 3600; // 30 days
const MAX_TIMEOUT_SECONDS = 3600; // 1 hour (safely below 32-bit setTimeout limit)
const MAX_STORAGE_KEYS_PER_STORE = 64;
const MAX_STORAGE_VALUE_CHARS = 16 * 1024;
const MAX_CAPTURED_STORAGE_BYTES = 64 * 1024;

export interface InteractiveLoginOptions {
  readonly transport: CdpTransport;
  readonly allowedOrigins: readonly string[];
  /** Optional starting URL to open (must belong to `allowedOrigins`; defaults to `allowedOrigins[0]`). */
  readonly startUrl?: string;
  /** Optional URL prefix on an allowlisted origin whose navigation completes capture automatically. */
  readonly postLoginUrl?: string;
  /** Optional safe CSS selector (no `[...]` attribute selectors) whose appearance completes capture. */
  readonly postLoginSelector?: string;
  /** Optional explicit TTL cap in seconds for the captured session expiry metadata. */
  readonly ttlSeconds?: number;
  /** Timeout waiting for human sign-in completion (defaults to 5 minutes; capped at 1 hour). */
  readonly timeoutMs?: number;
  /** Poll interval when `postLoginUrl` or `postLoginSelector` is set (defaults to 500 ms). */
  readonly pollIntervalMs?: number;
  /** Optional hook that resolves when the human confirms login is complete (e.g. pressing Enter). */
  readonly waitForUserReady?: (signal: AbortSignal) => Promise<void>;
  readonly now?: () => string;
}

export interface InteractiveLoginResult {
  readonly access: KeyringAccessSettings;
  readonly capturedAt: string;
  readonly expiresAt: string | null;
  readonly allowedOrigins: readonly string[];
  readonly cookieCount: number;
  readonly storageOriginCount: number;
  readonly storageKeyCount: number;
  readonly hiddenCredentialCount: number;
  readonly finalOrigin: string;
}

export interface RawCdpCookie {
  readonly name?: unknown;
  readonly value?: unknown;
  readonly domain?: unknown;
  readonly path?: unknown;
  readonly expires?: unknown;
  readonly httpOnly?: unknown;
  readonly secure?: unknown;
  readonly sameSite?: unknown;
  readonly sourcePort?: unknown;
  readonly sourceScheme?: unknown;
}

/** Parses compact durations like `30s`, `15m`, `4h`, or `1d` into bounded positive seconds. */
export function parseDurationSeconds(
  raw: string,
  flagName: string,
  maxSeconds = MAX_TTL_SECONDS,
): number {
  const m = DURATION_PATTERN.exec(raw.trim());
  if (m === null) {
    throw new Error(`Invalid ${flagName} ${JSON.stringify(raw)}: expected a duration like 30m, 4h, or 1d`);
  }
  const amount = Number(m[1]);
  const unit = m[2]!.toLowerCase();
  const mult = unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400;
  const seconds = amount * mult;
  if (!Number.isSafeInteger(seconds) || seconds < MIN_DURATION_SECONDS || seconds > maxSeconds) {
    const maxLabel =
      maxSeconds % 86400 === 0
        ? `${maxSeconds / 86400}d`
        : maxSeconds % 3600 === 0
          ? `${maxSeconds / 3600}h`
          : `${maxSeconds}s`;
    throw new Error(
      `Invalid ${flagName} ${JSON.stringify(raw)}: must be between ${MIN_DURATION_SECONDS}s and ${maxLabel}`,
    );
  }
  return seconds;
}

export function parseLoginTimeoutSeconds(raw: string): number {
  return parseDurationSeconds(raw, "--timeout", MAX_TIMEOUT_SECONDS);
}

/**
 * Waits for a human to press Enter on `stream` without firing a false cancellation on `rl.close()`.
 * Handles `AbortSignal`, EOF, and Ctrl+C (`SIGINT`) cleanly so callers always run teardown.
 */
export function waitForInteractiveLine(stream: Readable, signal: AbortSignal): Promise<void> {
  return new Promise<void>((resolveReady, rejectReady) => {
    if (signal.aborted) {
      resolveReady();
      return;
    }
    const rl = createInterface({ input: stream, crlfDelay: Infinity });
    let settled = false;

    const cleanup = () => {
      signal.removeEventListener("abort", onAbort);
      rl.close();
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolveReady();
    };
    signal.addEventListener("abort", onAbort, { once: true });

    rl.once("line", () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolveReady();
    });
    rl.once("SIGINT", () => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectReady(new Error("Interactive login cancelled by user (SIGINT)"));
    });
    rl.once("close", () => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", onAbort);
      rejectReady(new Error("Interactive login cancelled before confirmation"));
    });
  });
}

/**
 * RFC 6265 §5.1.3 domain matching: prevents capturing third-party IdP cookies (Okta, Google,
 * Cloudflare, etc.), single-label TLDs (`.com`), or IP suffix matches (`.1` vs `127.0.0.1`).
 */
export function cookieDomainMatchesHost(cookieDomain: string, hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const dom = cookieDomain.toLowerCase().replace(/\.$/, "");
  if (dom === "" || host === "") return false;
  if (dom.startsWith(".")) {
    const base = dom.slice(1);
    if (base === "" || !base.includes(".")) return false;
    const bareHost = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
    if (isIP(bareHost) !== 0) return false;
    return host === base || host.endsWith(`.${base}`);
  }
  return host === dom;
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

function sanitizeCookiePath(rawPath: unknown): string {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/") || rawPath.startsWith("//")) {
    return "/";
  }
  if (/[\r\n\x00?#]/.test(rawPath)) {
    return "/";
  }
  return rawPath;
}

/**
 * Filters raw CDP cookies strictly to `allowedOrigins`, drops expired/invalid cookies,
 * prioritizes exact-host & more-specific cookies over parent-domain cookies (preventing
 * cookie-tossing shadowing), and stamps host-only URLs scoped to the allowlisted origin.
 */
export function filterOriginScopedCookies(
  rawCookies: readonly RawCdpCookie[],
  allowedOrigins: readonly string[],
  nowSec: number,
): SessionCookie[] {
  const parsedOrigins = allowedOrigins
    .map((o) => {
      try {
        const u = new URL(o);
        return u.protocol === "http:" || u.protocol === "https:" ? u : null;
      } catch {
        return null;
      }
    })
    .filter((u): u is URL => u !== null);

  interface CandidateCookie {
    readonly cookie: SessionCookie;
    readonly exactHost: boolean;
    readonly domainLen: number;
    readonly secure: boolean;
    readonly expires: number;
  }

  const candidates: CandidateCookie[] = [];

  for (const raw of rawCookies) {
    if (typeof raw.name !== "string" || raw.name === "" || /[\x00-\x1f\x7f;]/.test(raw.name)) continue;
    if (typeof raw.value !== "string" || raw.value === "" || /[\x00-\x1f\x7f]/.test(raw.value)) continue;
    if (typeof raw.domain !== "string" || raw.domain.trim() === "") continue;

    const rawExpires = typeof raw.expires === "number" && Number.isFinite(raw.expires) ? raw.expires : -1;
    const flooredExpires = rawExpires > 0 ? Math.floor(rawExpires) : -1;
    if (rawExpires > 0 && flooredExpires <= nowSec) continue;

    const safePath = sanitizeCookiePath(raw.path);
    const sameSite =
      raw.sameSite === "Strict" || raw.sameSite === "Lax" || raw.sameSite === "None"
        ? raw.sameSite
        : undefined;
    const rawDomain = raw.domain.toLowerCase().replace(/\.$/, "");
    const exactHost = !rawDomain.startsWith(".");
    const rawSourcePort =
      typeof raw.sourcePort === "number" &&
      Number.isInteger(raw.sourcePort) &&
      raw.sourcePort > 0 &&
      raw.sourcePort <= 65535
        ? raw.sourcePort
        : null;
    const rawSourceScheme =
      raw.sourceScheme === "Secure" || raw.sourceScheme === "NonSecure" ? raw.sourceScheme : null;

    for (const originUrl of parsedOrigins) {
      if (!cookieDomainMatchesHost(raw.domain, originUrl.hostname)) continue;
      if (rawSourcePort !== null) {
        const originPort =
          originUrl.port !== "" ? Number(originUrl.port) : originUrl.protocol === "https:" ? 443 : 80;
        if (rawSourcePort !== originPort) continue;
      }
      if (rawSourceScheme === "Secure" && originUrl.protocol !== "https:") continue;
      if (rawSourceScheme === "NonSecure" && originUrl.protocol !== "http:") continue;
      const isSecureCookie = raw.secure === true;
      if (isSecureCookie && originUrl.protocol === "http:" && !isLoopbackHost(originUrl.hostname)) {
        continue;
      }
      // Chromium rejects SameSite=None without Secure.
      if (sameSite === "None" && !isSecureCookie) {
        continue;
      }
      const cookieUrl = `${originUrl.origin}${safePath}`;
      candidates.push({
        cookie: {
          name: raw.name,
          value: raw.value,
          url: cookieUrl,
          ...(typeof raw.httpOnly === "boolean" ? { httpOnly: raw.httpOnly } : {}),
          ...(typeof raw.secure === "boolean" ? { secure: raw.secure } : {}),
          ...(sameSite !== undefined ? { sameSite } : {}),
          ...(flooredExpires > 0 ? { expires: flooredExpires } : {}),
        },
        exactHost,
        domainLen: rawDomain.length,
        secure: isSecureCookie,
        expires: flooredExpires > 0 ? flooredExpires : Number.MAX_SAFE_INTEGER,
      });
    }
  }

  // Exact-host cookies win over parent-domain cookies; longer domain suffix, Secure, and later expiry win next.
  candidates.sort((a, b) => {
    if (a.exactHost !== b.exactHost) return a.exactHost ? -1 : 1;
    if (a.domainLen !== b.domainLen) return b.domainLen - a.domainLen;
    if (a.secure !== b.secure) return a.secure ? -1 : 1;
    return b.expires - a.expires;
  });

  const out: SessionCookie[] = [];
  const seen = new Set<string>();
  for (const item of candidates) {
    const key = `${item.cookie.url}\0${item.cookie.name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item.cookie);
  }
  return out;
}

function validateSafeSelector(selector: string): string {
  const trimmed = selector.trim();
  if (trimmed === "") {
    throw new Error("--post-login-selector must be a non-empty CSS selector");
  }
  if (trimmed.includes("[") || trimmed.includes("]")) {
    throw new Error(
      "Attribute selectors ([...]) are not allowed in --post-login-selector; use id, tag, or class selectors",
    );
  }
  return trimmed;
}

function toUtcIsoSeconds(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function redactErrorText(err: unknown): string {
  const redactor = new Redactor();
  return redactor.redact(err instanceof Error ? err.message : String(err));
}

function boundCapturedStorage(
  rawLocal: Record<string, string>,
  rawSession: Record<string, string>,
  budgetBytes: number,
): { readonly localStorage: Record<string, string>; readonly sessionStorage: Record<string, string> } {
  type TaggedEntry = {
    readonly bucket: "local" | "session";
    readonly key: string;
    readonly value: string;
    readonly bytes: number;
    readonly authLike: boolean;
  };
  const all: TaggedEntry[] = [];
  for (const [key, value] of Object.entries(rawLocal)) {
    if (value.length > MAX_STORAGE_VALUE_CHARS) continue;
    const authLike = credentialNamed(key) || tokenPieces(value).length > 0;
    all.push({
      bucket: "local",
      key,
      value,
      bytes: Buffer.byteLength(key, "utf8") + Buffer.byteLength(value, "utf8") + 8,
      authLike,
    });
  }
  for (const [key, value] of Object.entries(rawSession)) {
    if (value.length > MAX_STORAGE_VALUE_CHARS) continue;
    const authLike = credentialNamed(key) || tokenPieces(value).length > 0;
    all.push({
      bucket: "session",
      key,
      value,
      bytes: Buffer.byteLength(key, "utf8") + Buffer.byteLength(value, "utf8") + 8,
      authLike,
    });
  }
  // Keep credential/token-bearing entries first so SPA cache bloat cannot evict auth tokens.
  all.sort((a, b) => {
    if (a.authLike !== b.authLike) return a.authLike ? -1 : 1;
    return a.bytes - b.bytes;
  });

  const localStorage: Record<string, string> = {};
  const sessionStorage: Record<string, string> = {};
  let usedBytes = 0;
  let localCount = 0;
  let sessionCount = 0;

  for (const entry of all) {
    if (usedBytes + entry.bytes > budgetBytes) continue;
    if (entry.bucket === "local") {
      if (localCount >= MAX_STORAGE_KEYS_PER_STORE) continue;
      localStorage[entry.key] = entry.value;
      localCount += 1;
    } else {
      if (sessionCount >= MAX_STORAGE_KEYS_PER_STORE) continue;
      sessionStorage[entry.key] = entry.value;
      sessionCount += 1;
    }
    usedBytes += entry.bytes;
  }

  return { localStorage, sessionStorage };
}

const READ_ORIGIN_STORAGE_EXPR = `(() => {
  const MAX_KEYS = ${MAX_STORAGE_KEYS_PER_STORE * 4};
  const MAX_VAL = ${MAX_STORAGE_VALUE_CHARS};
  const out = { origin: location.origin, href: location.href, localStorage: {}, sessionStorage: {} };
  try {
    if (typeof localStorage !== "undefined") {
      const limit = Math.min(localStorage.length, MAX_KEYS);
      for (let i = 0; i < limit; i++) {
        const k = localStorage.key(i);
        if (k === null) continue;
        const v = localStorage.getItem(k) ?? "";
        if (v.length <= MAX_VAL) out.localStorage[k] = v;
      }
    }
  } catch {}
  try {
    if (typeof sessionStorage !== "undefined") {
      const limit = Math.min(sessionStorage.length, MAX_KEYS);
      for (let i = 0; i < limit; i++) {
        const k = sessionStorage.key(i);
        if (k === null) continue;
        const v = sessionStorage.getItem(k) ?? "";
        if (v.length <= MAX_VAL) out.sessionStorage[k] = v;
      }
    }
  } catch {}
  return out;
})()`;

async function evalInSession<T>(
  transport: CdpTransport,
  sessionId: string,
  expression: string,
): Promise<T | undefined> {
  const res = await transport.send(
    "Runtime.evaluate",
    { expression, returnByValue: true, awaitPromise: false },
    sessionId,
  );
  if (res.exceptionDetails !== undefined) return undefined;
  const result = res.result as { value?: unknown } | undefined;
  return result?.value as T | undefined;
}

/**
 * Runs an interactive human login capture over `options.transport`, capturing only
 * origin-scoped cookies and bounded web storage with explicit expiry metadata, then
 * always closes the browser transport cleanly (even on validation failure or SIGINT).
 */
export async function captureInteractiveLoginSession(
  options: InteractiveLoginOptions,
): Promise<InteractiveLoginResult> {
  let browserContextId: string | null = null;

  try {
    const now = options.now ?? (() => toUtcIsoSeconds(Date.now()));
    const allowedOrigins = [
      ...new Set(options.allowedOrigins.map(normalizeOrigin).filter((o) => o !== "null")),
    ];
    if (allowedOrigins.length === 0) {
      throw new Error("Interactive login requires at least one valid http(s) --origin");
    }
    const allowedSet = new Set(allowedOrigins);

    const startUrl = options.startUrl ?? allowedOrigins[0]!;
    let parsedStart: URL;
    try {
      parsedStart = new URL(startUrl);
    } catch {
      throw new Error("Invalid start URL for interactive login");
    }
    if (parsedStart.username !== "" || parsedStart.password !== "") {
      throw new Error("Start URL must not contain embedded credentials");
    }
    if (!allowedSet.has(parsedStart.origin)) {
      throw new Error(
        `Start URL origin ${parsedStart.origin} is outside allowed origins (${allowedOrigins.join(", ")})`,
      );
    }

    let postLoginPrefix: string | null = null;
    if (options.postLoginUrl !== undefined) {
      let parsedPost: URL;
      try {
        parsedPost = new URL(options.postLoginUrl);
      } catch {
        throw new Error("Invalid --post-login-url: expected http:// or https:// URL");
      }
      if (parsedPost.username !== "" || parsedPost.password !== "") {
        throw new Error("--post-login-url must not contain embedded credentials");
      }
      if (!allowedSet.has(parsedPost.origin)) {
        throw new Error(
          `--post-login-url origin ${parsedPost.origin} must belong to allowed origins (${allowedOrigins.join(", ")})`,
        );
      }
      postLoginPrefix = parsedPost.href;
    }

    const postLoginSelector =
      options.postLoginSelector !== undefined ? validateSafeSelector(options.postLoginSelector) : null;

    if (options.waitForUserReady === undefined && postLoginPrefix === null && postLoginSelector === null) {
      throw new Error(
        "Interactive login requires a TTY confirmation prompt or --post-login-url / --post-login-selector",
      );
    }

    const rawTimeoutMs = options.timeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS;
    const timeoutMs = Math.min(Math.max(rawTimeoutMs, 100), MAX_TIMEOUT_SECONDS * 1000);
    const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;

    // Prefer attaching to the already-open visible page tab (avoids spawning a second blank Chrome window).
    const targetsRes: Record<string, unknown> = await options.transport
      .send("Target.getTargets")
      .catch(() => ({}));
    const targetInfos = Array.isArray(targetsRes.targetInfos)
      ? (targetsRes.targetInfos as { targetId?: unknown; type?: unknown; url?: unknown }[])
      : [];
    const existingPage = targetInfos.find(
      (t) => t.type === "page" && typeof t.targetId === "string" && t.targetId !== "",
    );

    let targetId: string;
    if (existingPage !== undefined && typeof existingPage.targetId === "string") {
      targetId = existingPage.targetId;
    } else {
      const ctx = await options.transport.send("Target.createBrowserContext", {
        disposeOnDetach: true,
      });
      browserContextId =
        typeof ctx.browserContextId === "string" ? ctx.browserContextId : null;
      const created = await options.transport.send("Target.createTarget", {
        url: "about:blank",
        ...(browserContextId !== null ? { browserContextId } : {}),
      });
      targetId = typeof created.targetId === "string" ? created.targetId : "default-target";
    }

    const attached = await options.transport.send("Target.attachToTarget", {
      targetId,
      flatten: true,
    });
    const sessionId = typeof attached.sessionId === "string" ? attached.sessionId : "default-session";

    await options.transport.send("Page.enable", {}, sessionId);
    await options.transport.send("Runtime.enable", {}, sessionId);
    await options.transport.send("Network.enable", {}, sessionId).catch(() => {});

    const nav = await options.transport.send("Page.navigate", { url: parsedStart.href }, sessionId);
    if (typeof nav.errorText === "string" && nav.errorText !== "") {
      throw new Error(`Failed to open login page: ${redactErrorText(nav.errorText)}`);
    }

    // Wait for human confirmation and/or post-login auto-detection, tearing down cleanly on SIGINT/SIGTERM.
    const abort = new AbortController();
    const waiters: Promise<void>[] = [];

    if (options.waitForUserReady !== undefined) {
      waiters.push(options.waitForUserReady(abort.signal));
    }

    if (postLoginPrefix !== null || postLoginSelector !== null) {
      const selLit = postLoginSelector !== null ? JSON.stringify(postLoginSelector) : "null";
      // Read raw page state in browser, evaluate allowlist & prefix matching in Node (immune to main-world prototype tampering).
      const probeExpr = `(() => ({
        origin: typeof location === "object" && location ? String(location.origin ?? "") : "",
        href: typeof location === "object" && location ? String(location.href ?? "") : "",
        selectorPresent: ${selLit} === null ? true : (typeof document === "object" && document ? document.querySelector(${selLit}) !== null : false),
      }))()`;

      const sleepTick = () =>
        new Promise<void>((r) => {
          const t = setTimeout(r, pollIntervalMs);
          abort.signal.addEventListener(
            "abort",
            () => {
              clearTimeout(t);
              r();
            },
            { once: true },
          );
        });

      waiters.push(
        new Promise<void>((resolve, reject) => {
          const poll = async () => {
            // Wait one tick after Page.navigate so initial pages that immediately redirect to an IdP don't trigger at t=0.
            await sleepTick();
            while (!abort.signal.aborted) {
              try {
                const probe = await evalInSession<{
                  origin?: unknown;
                  href?: unknown;
                  selectorPresent?: unknown;
                }>(options.transport, sessionId, probeExpr);
                const probeOrigin = typeof probe?.origin === "string" ? normalizeOrigin(probe.origin) : "null";
                const probeHref = typeof probe?.href === "string" ? probe.href : "";
                const originOk = allowedSet.has(probeOrigin);
                const prefixOk =
                  postLoginPrefix === null || matchesPostLoginUrl(probeHref, postLoginPrefix);
                const selectorOk = postLoginSelector === null || probe?.selectorPresent === true;
                if (originOk && prefixOk && selectorOk) {
                  resolve();
                  return;
                }
              } catch (e) {
                if (abort.signal.aborted) return;
                const msg = redactErrorText(e);
                if (msg.includes("CDP transport is closed") || msg.includes("WebSocket closed")) {
                  reject(new Error("Browser window was closed before sign-in completed"));
                  return;
                }
              }
              await sleepTick();
            }
          };
          void poll();
        }),
      );
    }

    let rejectSignal: ((err: Error) => void) | null = null;
    const signalPromise = new Promise<never>((_resolve, reject) => {
      rejectSignal = reject;
    });
    const onSigInt = () => rejectSignal?.(new Error("Interactive login cancelled (SIGINT)"));
    const onSigTerm = () => rejectSignal?.(new Error("Interactive login cancelled (SIGTERM)"));
    process.once("SIGINT", onSigInt);
    process.once("SIGTERM", onSigTerm);

    let timeoutTimer: NodeJS.Timeout | undefined;
    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timeoutTimer = setTimeout(() => {
        reject(new Error(`Timed out after ${Math.round(timeoutMs / 1000)}s waiting for interactive sign-in`));
      }, timeoutMs);
    });

    try {
      await Promise.race([Promise.race(waiters), timeoutPromise, signalPromise]);
    } finally {
      abort.abort();
      if (timeoutTimer !== undefined) clearTimeout(timeoutTimer);
      process.off("SIGINT", onSigInt);
      process.off("SIGTERM", onSigTerm);
    }

    // Locate an active page session on an allowlisted origin (handles OAuth popups/new tabs too).
    let activeSessionId = sessionId;
    let pageSnapshot = await evalInSession<{
      origin?: string;
      href?: string;
      localStorage?: Record<string, string>;
      sessionStorage?: Record<string, string>;
    }>(options.transport, activeSessionId, READ_ORIGIN_STORAGE_EXPR).catch(() => undefined);

    let currentOrigin =
      typeof pageSnapshot?.origin === "string" ? normalizeOrigin(pageSnapshot.origin) : "null";

    if (!allowedSet.has(currentOrigin)) {
      const latestTargets: Record<string, unknown> = await options.transport
        .send("Target.getTargets")
        .catch(() => ({}));
      const infos = Array.isArray(latestTargets.targetInfos)
        ? (latestTargets.targetInfos as { targetId?: unknown; type?: unknown; url?: unknown }[])
        : [];
      const matchingPage = infos.find(
        (t) =>
          t.type === "page" &&
          typeof t.targetId === "string" &&
          typeof t.url === "string" &&
          allowedSet.has(normalizeOrigin(t.url)),
      );
      if (matchingPage !== undefined && typeof matchingPage.targetId === "string") {
        const reattached = await options.transport.send("Target.attachToTarget", {
          targetId: matchingPage.targetId,
          flatten: true,
        });
        if (typeof reattached.sessionId === "string") {
          activeSessionId = reattached.sessionId;
          pageSnapshot = await evalInSession<{
            origin?: string;
            href?: string;
            localStorage?: Record<string, string>;
            sessionStorage?: Record<string, string>;
          }>(options.transport, activeSessionId, READ_ORIGIN_STORAGE_EXPR).catch(() => undefined);
          currentOrigin =
            typeof pageSnapshot?.origin === "string" ? normalizeOrigin(pageSnapshot.origin) : "null";
        }
      }
    }

    if (!allowedSet.has(currentOrigin)) {
      const observedLabel = currentOrigin === "null" ? "an unknown page" : currentOrigin;
      throw new Error(
        `Sign-in did not land on an allowlisted origin (currently on ${observedLabel}; expected ${allowedOrigins.join(", ")}). Complete SSO/MFA sign-in until the browser returns to your target origin, then try again.`,
      );
    }

    const capturedAt = now();
    const nowMs = Date.parse(capturedAt);
    const nowSec = Math.floor(nowMs / 1000);

    // Query Storage.getCookies on the Browser target first so ALL path-scoped cookies on
    // allowlisted origins (e.g. WordPress `Path=/wp-admin` & `/wp-content/plugins`, or `/admin`)
    // are captured even when the user landed on `/`. `filterOriginScopedCookies` strictly
    // filters by domain, `sourcePort`, and `sourceScheme` so third-party / sibling-port IdP
    // cookies are never captured. Fall back to `Network.getCookies` when `Storage.getCookies`
    // is unsupported or returns empty.
    const storageCookieRes = await options.transport
      .send(
        "Storage.getCookies",
        browserContextId !== null ? { browserContextId } : {},
      )
      .catch(() => undefined);
    const storageCookies = Array.isArray(storageCookieRes?.cookies)
      ? (storageCookieRes.cookies as RawCdpCookie[])
      : [];

    let rawCookies: RawCdpCookie[] = storageCookies;
    if (rawCookies.length === 0) {
      const cookieUrlSet = new Set(allowedOrigins.map((o) => `${o}/`));
      cookieUrlSet.add(parsedStart.href);
      if (typeof pageSnapshot?.href === "string" && allowedSet.has(normalizeOrigin(pageSnapshot.href))) {
        cookieUrlSet.add(pageSnapshot.href);
      }
      const networkCookieRes = await options.transport
        .send("Network.getCookies", { urls: [...cookieUrlSet] }, activeSessionId)
        .catch(() => undefined);
      if (Array.isArray(networkCookieRes?.cookies)) {
        rawCookies = networkCookieRes.cookies as RawCdpCookie[];
      }
    }
    const cookies = filterOriginScopedCookies(rawCookies, allowedOrigins, nowSec);

    // Capture bounded origin-scoped localStorage / sessionStorage only from allowlisted origin(s).
    const cookiesBytes = Buffer.byteLength(JSON.stringify(cookies), "utf8");
    const storageBudget = Math.max(
      0,
      Math.min(MAX_CAPTURED_STORAGE_BYTES, MAX_KEYRING_PAYLOAD_BYTES - cookiesBytes - 4096),
    );
    const storage: OriginStorageEntry[] = [];
    if (pageSnapshot !== undefined && allowedSet.has(currentOrigin) && storageBudget > 0) {
      const rawLocal =
        typeof pageSnapshot.localStorage === "object" && pageSnapshot.localStorage !== null
          ? Object.fromEntries(
              Object.entries(pageSnapshot.localStorage).filter(
                (entry): entry is [string, string] => typeof entry[1] === "string",
              ),
            )
          : {};
      const rawSession =
        typeof pageSnapshot.sessionStorage === "object" && pageSnapshot.sessionStorage !== null
          ? Object.fromEntries(
              Object.entries(pageSnapshot.sessionStorage).filter(
                (entry): entry is [string, string] => typeof entry[1] === "string",
              ),
            )
          : {};
      const bounded = boundCapturedStorage(rawLocal, rawSession, storageBudget);
      const hasLocal = Object.keys(bounded.localStorage).length > 0;
      const hasSession = Object.keys(bounded.sessionStorage).length > 0;
      if (hasLocal || hasSession) {
        storage.push({
          origin: currentOrigin,
          ...(hasLocal ? { localStorage: bounded.localStorage } : {}),
          ...(hasSession ? { sessionStorage: bounded.sessionStorage } : {}),
        });
      }
    }

    if (cookies.length === 0 && storage.length === 0) {
      throw new Error(
        `No origin-scoped cookies or web storage were captured for ${allowedOrigins.join(", ")}. Ensure sign-in succeeded before completing capture.`,
      );
    }

    // Compute explicit fail-closed expiry metadata: earliest finite cookie expiry, capped by optional --ttl.
    const cookieExpiriesMs = cookies
      .map((c) => c.expires)
      .filter((e): e is number => typeof e === "number" && Number.isFinite(e) && e > 0)
      .map((sec) => Math.floor(sec * 1000));
    const earliestCookieMs = cookieExpiriesMs.length > 0 ? Math.min(...cookieExpiriesMs) : null;
    const ttlExpiryMs =
      options.ttlSeconds !== undefined ? nowMs + options.ttlSeconds * 1000 : null;

    let effectiveExpiryMs: number | null = null;
    if (earliestCookieMs !== null && ttlExpiryMs !== null) {
      effectiveExpiryMs = Math.min(earliestCookieMs, ttlExpiryMs);
    } else if (earliestCookieMs !== null) {
      effectiveExpiryMs = earliestCookieMs;
    } else if (ttlExpiryMs !== null) {
      effectiveExpiryMs = ttlExpiryMs;
    }
    const expiresAt = effectiveExpiryMs !== null ? toUtcIsoSeconds(effectiveExpiryMs) : null;

    const access = validateKeyringAccessSettings({
      ...(cookies.length > 0 ? { cookies } : {}),
      ...(storage.length > 0 ? { storage } : {}),
      allowedOrigins,
      session: {
        capturedAt,
        expiresAt,
        source: "interactive-login",
      },
    });

    const storageKeyCount = storage.reduce(
      (sum, entry) =>
        sum +
        Object.keys(entry.localStorage ?? {}).length +
        Object.keys(entry.sessionStorage ?? {}).length,
      0,
    );

    return {
      access,
      capturedAt,
      expiresAt,
      allowedOrigins,
      cookieCount: cookies.length,
      storageOriginCount: storage.length,
      storageKeyCount,
      hiddenCredentialCount: countHiddenCredentials(access),
      finalOrigin: currentOrigin,
    };
  } finally {
    if (browserContextId !== null) {
      await options.transport
        .send("Target.disposeBrowserContext", { browserContextId })
        .catch(() => {});
    }
    await options.transport.close().catch(() => {});
  }
}
