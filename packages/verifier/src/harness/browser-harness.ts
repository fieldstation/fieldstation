// Credential-blind browser harness built over `CdpTransport`.
//
// Security invariants:
// 1. Per-origin CDP `Fetch` auth & header injection (never leaks across redirects/OOPIFs).
// 2. CDP-free cookie isolation (session cookies injected strictly on allowlisted origins,
//    `Cookie`/`Set-Cookie` stripped from agent-visible traffic, zero CDP cookie-read exposure).
// 3. Session & output redaction (all registered credentials + rotated session storage values +
//    baseline token/URL patterns scrubbed from snapshots, console, network, errors, replay).
// 4. Screenshot withholding (captures PNGs with SHA-256 hashes for human triage, withholding
//    bytes from the agent whenever visible page text / non-password inputs / open shadow roots
//    contain a registered secret).
// 5. Build meta-tag tracking (`known` | `changed` | `unverified`, exact 40-char SHA binding).
// 6. Redacted replay frame log for M3 ephemeral localhost triage & 0-token retest.

import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import {
  AccessController,
  accessSecrets,
  normalizeOrigin,
  type AccessSettings,
  type FormLoginCredentials,
} from "./access.ts";
import {
  executeFormLoginStep,
  type FormLoginProfileConfig,
  type FormLoginResult,
} from "../form-login.ts";
import {
  BuildTracker,
  DEFAULT_BUILD_META_TAG,
  type BuildReading,
  type BuildStateSummary,
} from "./build.ts";
import { BLOCKED_AGENT_CDP_METHODS, type CdpTransport } from "./cdp-transport.ts";
import { ReplayRecorder, type ReplayManifest } from "./replay.ts";
import { Redactor, sessionSecrets, type StoredState } from "./secrets.ts";

/**
 * Evaluates visible text, non-hidden/non-password form field values, and open shadow roots
 * to determine whether a screenshot would visually reveal a secret (lifted from legacy chromium.ts).
 */
export const SHOWN_IN_FRAME_EXPR = `(() => {
  const shown = [];
  const visit = (root) => {
    if (!root) return;
    if (root.body?.innerText) shown.push(root.body.innerText);
    for (const field of root.querySelectorAll("input:not([type=hidden]):not([type=password]), textarea, select")) {
      if (field.type !== "password") shown.push(String(field.value ?? ""));
    }
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot !== null) {
        shown.push(host.textContent ?? "");
        for (const node of host.shadowRoot.childNodes) {
          shown.push(node.nodeType === Node.TEXT_NODE ? node.data : (node.innerText ?? ""));
        }
        visit(host.shadowRoot);
      }
      if (host.tagName === "IFRAME") {
        try {
          if (host.contentDocument) visit(host.contentDocument);
        } catch {}
      }
    }
  };
  visit(document);
  return shown.join("\\n");
})()`;

/** Narrow, redacted DOM/ARIA-style snapshot expression for agents. */
const SNAPSHOT_EXPR = `(() => {
  const title = document.title ?? "";
  const url = location.href;
  const text = (document.body?.innerText ?? "").slice(0, 12000);
  const interactive = Array.from(
    document.querySelectorAll("a[href], button, input:not([type=hidden]), textarea, select, [role=button], [role=link]"),
  )
    .slice(0, 80)
    .map((el, i) => ({
      index: i,
      tag: el.tagName.toLowerCase(),
      type: el.getAttribute("type"),
      role: el.getAttribute("role"),
      id: el.id || null,
      name: el.getAttribute("name"),
      label: (el.getAttribute("aria-label") || el.textContent || "").trim().slice(0, 120),
      value: el.tagName === "INPUT" && el.type === "password" ? "[MASKED]" : ("value" in el ? String(el.value ?? "").slice(0, 120) : null),
    }));
  return { title, url, text, interactive };
})()`;

/** Internal storage read expression (localStorage + sessionStorage; never returned to agent). */
const STORAGE_SECRETS_EXPR = `(() => {
  const out = [];
  for (const store of [typeof localStorage !== "undefined" ? localStorage : null, typeof sessionStorage !== "undefined" ? sessionStorage : null]) {
    if (!store) continue;
    try {
      for (let i = 0; i < store.length; i++) {
        const name = store.key(i);
        if (name !== null) out.push({ name, value: store.getItem(name) ?? "" });
      }
    } catch {}
  }
  return out;
})()`;

export interface HarnessCapture {
  readonly sha256: string;
  readonly mediaType: "image/png";
  readonly bytes: Uint8Array;
  readonly filename: string;
  readonly filePath: string | null;
  readonly url: string;
  readonly label: string | null;
  readonly withheldReason: string | null;
}

export interface AgentScreenshotResult {
  readonly sha256: string;
  readonly url: string;
  readonly withheld: boolean;
  readonly withheldReason: string | null;
  /** `null` whenever `withheld === true`, preventing credential/session image leakage to the agent. */
  readonly imageBase64: string | null;
}

export interface AgentSnapshot {
  readonly url: string;
  readonly title: string;
  readonly text: string;
  readonly interactive: readonly {
    readonly index: number;
    readonly tag: string;
    readonly type: string | null;
    readonly role: string | null;
    readonly id: string | null;
    readonly name: string | null;
    readonly label: string;
    readonly value: string | null;
  }[];
  readonly build: BuildStateSummary;
}

export interface RedactedConsoleEntry {
  readonly level: string;
  readonly text: string;
  readonly at: string;
}

export interface RedactedNetworkEntry {
  readonly requestId: string;
  readonly method: string;
  readonly url: string;
  readonly status: number | null;
  readonly at: string;
}

export interface NavigateResult {
  readonly url: string;
  readonly status: number | null;
  readonly build: BuildReading;
  /** Whether the final document origin after redirects belongs to `allowedOrigins`. */
  readonly finalOriginAllowed?: boolean;
  /** True when a credentialed navigation was redirected to a same-origin sign-in wall. */
  readonly redirectedToLoginWall?: boolean;
}

export interface BrowserDriver {
  readonly runId: string;
  readonly allowedOrigins: readonly string[];
  readonly hiddenCredentialCount: number;
  start(): Promise<void>;
  navigate(url: string): Promise<NavigateResult>;
  snapshot(): Promise<AgentSnapshot>;
  click(selector: string): Promise<{ readonly ok: true; readonly url: string }>;
  type(selector: string, text: string): Promise<{ readonly ok: true; readonly url: string }>;
  press(key: string): Promise<{ readonly ok: true; readonly url: string }>;
  screenshot(label?: string): Promise<AgentScreenshotResult>;
  checkBuild(): Promise<BuildReading>;
  consoleLogs(): readonly RedactedConsoleEntry[];
  networkSummary(): readonly RedactedNetworkEntry[];
  buildSummary(): BuildStateSummary;
  captures(): readonly HarnessCapture[];
  replayManifest(): ReplayManifest;
  redactText?(text: string): string;
  close(): Promise<void>;
}

export interface CredentialBlindHarnessOptions {
  readonly runId: string;
  readonly transport: CdpTransport;
  readonly allowedOrigins: readonly string[];
  readonly access?: AccessSettings;
  readonly expectedHeadSha?: string | null;
  readonly buildMetaTag?: string;
  readonly capturesDir?: string;
  readonly navigationTimeoutMs?: number;
  readonly now?: () => string;
}

/** Rejects CSS attribute-value selectors to prevent blind DOM/token oracle exfiltration. */
export function assertSafeDomSelector(selector: string): void {
  if (selector.trim() === "" || /[\x00-\x1f\x7f]/.test(selector)) {
    throw new Error("Selector must be a non-empty string without control characters");
  }
  if (selector.includes("[") || selector.includes("]")) {
    throw new Error(
      "Attribute selectors ([...]) are blocked by Fieldstation's credential-blind DOM fence; select elements by id, tag, or class",
    );
  }
}

function sha256Bytes(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Rejects direct agent invocation of sensitive CDP methods (defense-in-depth). */
export function assertAgentCdpMethodAllowed(method: string): void {
  if (BLOCKED_AGENT_CDP_METHODS.has(method)) {
    throw new Error(`CDP method ${method} is blocked by Fieldstation's credential-blind cookie fence`);
  }
}

/** Builds an origin-guarded top-frame document script to seed captured localStorage / sessionStorage. */
function buildStorageSeedScript(
  expectedOrigin: string,
  localEntries: Readonly<Record<string, string>>,
  sessionEntries: Readonly<Record<string, string>>,
): string {
  const originLit = JSON.stringify(expectedOrigin);
  const localLit = JSON.stringify(Object.entries(localEntries));
  const sessionLit = JSON.stringify(Object.entries(sessionEntries));
  return `(() => {
  if (typeof window === "undefined" || window !== window.top) return;
  if (typeof location === "undefined" || location.origin !== ${originLit}) return;
  try {
    if (typeof localStorage !== "undefined") {
      for (const [k, v] of ${localLit}) localStorage.setItem(k, v);
    }
  } catch {}
  try {
    if (typeof sessionStorage !== "undefined") {
      for (const [k, v] of ${sessionLit}) sessionStorage.setItem(k, v);
    }
  } catch {}
})();`;
}

const SAME_ORIGIN_LOGIN_PATH_RE =
  /(?:^|\/)(?:wp-login\.php|login|signin|sign-in|log-in|session\/new|auth\/login|sso\/login|account\/login)(?:\/|$)/i;

function normalizePathname(rawUrl: string): string | null {
  try {
    const p = new URL(rawUrl).pathname;
    return p.length > 1 && p.endsWith("/") ? p.slice(0, -1) : p;
  } catch {
    return null;
  }
}

/** Detects whether a credentialed navigation was rejected by the server (401/403, off-origin SSO redirect, or same-origin sign-in wall redirect). */
export function detectSessionRejection(
  nav: Pick<NavigateResult, "url" | "status" | "finalOriginAllowed" | "redirectedToLoginWall">,
): { readonly rejected: boolean; readonly reason: string | null } {
  if (nav.status === 401 || nav.status === 403) {
    return {
      rejected: true,
      reason: `Session rejected by target origin (HTTP ${nav.status})`,
    };
  }
  if (nav.finalOriginAllowed === false) {
    const offOrigin = normalizeOrigin(nav.url);
    const label = offOrigin !== "null" ? offOrigin : "a non-allowlisted origin";
    return {
      rejected: true,
      reason: `Session rejected: redirected to ${label} (outside allowlisted origins)`,
    };
  }
  if (nav.redirectedToLoginWall === true) {
    const landedPath = normalizePathname(nav.url) ?? "sign-in page";
    return {
      rejected: true,
      reason: `Session rejected: redirected to same-origin sign-in page (${landedPath})`,
    };
  }
  return { rejected: false, reason: null };
}

/**
 * Credential-blind Chromium harness over `CdpTransport`.
 * Never exposes the underlying CDP transport, cookies, auth headers, or withheld screenshots.
 */
export class CredentialBlindHarness implements BrowserDriver {
  readonly runId: string;
  readonly allowedOrigins: readonly string[];
  readonly #transport: CdpTransport;
  readonly #access: AccessController;
  readonly #accessSettings: AccessSettings;
  readonly #redactor: Redactor;
  readonly #buildTracker: BuildTracker;
  readonly #replay: ReplayRecorder;
  readonly #capturesDir: string | null;
  readonly #navigationTimeoutMs: number;
  readonly #now: () => string;

  #browserContextId: string | null = null;
  #sessionId: string | null = null;
  #mainFrameId: string | null = null;
  #started = false;
  #closed = false;
  #currentUrl = "about:blank";
  #lastNavStatus: number | null = null;
  #loadWaiters: (() => void)[] = [];
  #suppressRecording = false;

  readonly #captures: HarnessCapture[] = [];
  readonly #consoleLogs: RedactedConsoleEntry[] = [];
  readonly #networkMap = new Map<string, RedactedNetworkEntry>();
  readonly #pendingStorageScripts = new Map<string, string>();

  constructor(options: CredentialBlindHarnessOptions) {
    this.runId = options.runId;
    this.allowedOrigins = [
      ...new Set(options.allowedOrigins.map(normalizeOrigin).filter((o) => o !== "null")),
    ];
    if (this.allowedOrigins.length === 0) {
      throw new Error("CredentialBlindHarness requires at least one valid http(s) allowed origin");
    }
    this.#transport = options.transport;
    this.#accessSettings = options.access ?? {};
    this.#access = new AccessController(this.#accessSettings, this.allowedOrigins);
    this.#redactor = new Redactor(accessSecrets(this.#accessSettings));
    this.#buildTracker = new BuildTracker({
      metaTagName: options.buildMetaTag ?? DEFAULT_BUILD_META_TAG,
      expectedHeadSha: options.expectedHeadSha ?? null,
      allowedOrigins: this.allowedOrigins,
    });
    this.#now = options.now ?? (() => new Date().toISOString().replace(/\.\d{3}Z$/, "Z"));
    this.#replay = new ReplayRecorder(this.runId, this.#redactor, this.#now);
    this.#capturesDir = options.capturesDir ?? null;
    this.#navigationTimeoutMs = options.navigationTimeoutMs ?? 15_000;
  }

  get hiddenCredentialCount(): number {
    return this.#access.hiddenCredentialCount;
  }

  async start(): Promise<void> {
    if (this.#started) return;
    const ctx = await this.#transport.send("Target.createBrowserContext", {
      disposeOnDetach: true,
    });
    this.#browserContextId =
      typeof ctx.browserContextId === "string" ? ctx.browserContextId : "default-context";

    const target = await this.#transport.send("Target.createTarget", {
      url: "about:blank",
      browserContextId: this.#browserContextId,
    });
    const targetId = typeof target.targetId === "string" ? target.targetId : "default-target";

    const attached = await this.#transport.send("Target.attachToTarget", {
      targetId,
      flatten: true,
    });
    this.#sessionId =
      typeof attached.sessionId === "string" ? attached.sessionId : "default-session";

    // Attach per-origin Fetch interception BEFORE enabling navigation or setting cookies.
    await this.#access.attachToCdp(this.#transport, this.#sessionId);
    await this.#transport.send("Page.enable", {}, this.#sessionId);
    await this.#transport.send("Runtime.enable", {}, this.#sessionId);
    await this.#transport.send("Network.enable", {}, this.#sessionId);

    // Inject configured session cookies strictly for allowlisted origins (CDP-free from agent).
    for (const cookie of this.#accessSettings.cookies ?? []) {
      const origin = normalizeOrigin(cookie.url);
      if (!this.#access.isAllowedOrigin(cookie.url)) {
        throw new Error(
          `Refusing to inject session cookie ${JSON.stringify(cookie.name)} for non-allowlisted origin ${origin}`,
        );
      }
      const parsedCookieUrl = new URL(cookie.url);
      const setRes = await this.#transport.send(
        "Network.setCookie",
        {
          name: cookie.name,
          value: cookie.value,
          url: cookie.url,
          path: parsedCookieUrl.pathname || "/",
          httpOnly: cookie.httpOnly ?? true,
          secure: cookie.secure ?? cookie.url.startsWith("https://"),
          sameSite: cookie.sameSite ?? "Lax",
          ...(cookie.expires !== undefined ? { expires: cookie.expires } : {}),
        },
        this.#sessionId,
      );
      if (setRes.success === false) {
        throw new Error(
          `Chromium rejected setting session cookie ${JSON.stringify(cookie.name)} for ${origin}`,
        );
      }
    }

    // Seed configured origin-scoped web storage via one-shot isolated-world top-frame scripts
    // (removed right after first navigation attempt so live app updates are never clobbered).
    for (const entry of this.#accessSettings.storage ?? []) {
      const storageOrigin = normalizeOrigin(entry.origin);
      if (!this.#access.isAllowedOrigin(storageOrigin)) {
        throw new Error(
          `Refusing to inject web storage for non-allowlisted origin ${storageOrigin}`,
        );
      }
      const source = buildStorageSeedScript(
        storageOrigin,
        entry.localStorage ?? {},
        entry.sessionStorage ?? {},
      );
      const res = await this.#transport.send(
        "Page.addScriptToEvaluateOnNewDocument",
        { source, worldName: "fieldstation-seed" },
        this.#sessionId,
      );
      if (typeof res.identifier === "string" && res.identifier !== "") {
        this.#pendingStorageScripts.set(storageOrigin, res.identifier);
      }
    }

    // Observe redacted console & network metadata (strictly stripping Cookie/Set-Cookie/Authorization).
    this.#transport.on(
      "Runtime.consoleAPICalled",
      (params) => {
        if (this.#suppressRecording) return;
        const level = typeof params.type === "string" ? params.type : "log";
        const args = Array.isArray(params.args) ? params.args : [];
        const rawText = args
          .map((a) => {
            const o = a as { value?: unknown; description?: unknown };
            return typeof o.value === "string"
              ? o.value
              : typeof o.description === "string"
                ? o.description
                : JSON.stringify(o.value ?? "");
          })
          .join(" ");
        this.#consoleLogs.push({
          level,
          text: this.#redactor.redact(rawText),
          at: this.#now(),
        });
      },
      this.#sessionId,
    );

    this.#transport.on(
      "Network.requestWillBeSent",
      (params) => {
        if (this.#suppressRecording) return;
        const requestId = typeof params.requestId === "string" ? params.requestId : "";
        const req = params.request as { url?: unknown; method?: unknown } | undefined;
        if (requestId === "" || typeof req?.url !== "string") return;
        this.#networkMap.set(requestId, {
          requestId,
          method: typeof req.method === "string" ? req.method : "GET",
          url: this.#redactor.redactUrl(req.url),
          status: null,
          at: this.#now(),
        });
      },
      this.#sessionId,
    );

    this.#transport.on(
      "Page.loadEventFired",
      () => {
        const waiters = this.#loadWaiters;
        this.#loadWaiters = [];
        for (const w of waiters) w();
      },
      this.#sessionId,
    );

    this.#transport.on(
      "Network.responseReceived",
      (params) => {
        const requestId = typeof params.requestId === "string" ? params.requestId : "";
        const frameId = typeof params.frameId === "string" ? params.frameId : null;
        const res = params.response as { status?: unknown; url?: unknown } | undefined;
        const status = typeof res?.status === "number" ? res.status : null;
        const isMainDoc =
          params.type === "Document" &&
          (this.#mainFrameId === null || frameId === null || frameId === this.#mainFrameId);
        if (isMainDoc && status !== null) {
          if (this.#mainFrameId === null && frameId !== null) {
            this.#mainFrameId = frameId;
          }
          this.#lastNavStatus = status;
          if (typeof res?.url === "string") this.#currentUrl = res.url;
        }
        if (this.#suppressRecording) return;
        const existing = this.#networkMap.get(requestId);
        if (existing !== undefined) {
          this.#networkMap.set(requestId, {
            ...existing,
            status,
            url:
              typeof res?.url === "string"
                ? this.#redactor.redactUrl(res.url)
                : existing.url,
          });
        }
      },
      this.#sessionId,
    );

    this.#started = true;
  }

  /**
   * Executes a credential-blind HTML form sign-in step BEFORE any agent connects or
   * any replay frames are recorded. Suppresses and clears all login-step console,
   * network, and replay artifacts so login DOM/inputs never leak (Hard Invariant #5).
   */
  async performFormLogin(
    config: FormLoginProfileConfig,
    credentials: FormLoginCredentials,
    options: { readonly timeoutMs?: number; readonly pollIntervalMs?: number } = {},
  ): Promise<FormLoginResult> {
    this.#assertReady();
    this.#suppressRecording = true;
    try {
      const result = await executeFormLoginStep({
        transport: this.#transport,
        sessionId: this.#sessionId!,
        allowedOrigins: this.allowedOrigins,
        config,
        credentials,
        registerSecrets: (secrets) => this.#redactor.add(secrets),
        getLastDocStatus: () => ({ status: this.#lastNavStatus, url: this.#currentUrl }),
        resetLastDocStatus: () => {
          this.#lastNavStatus = null;
        },
        setMainFrameId: (frameId) => {
          this.#mainFrameId = frameId;
        },
        prepareLoadWait: () => {
          let loaded = false;
          let resolveWait: (() => void) | null = null;
          const onLoad = () => {
            loaded = true;
            resolveWait?.();
            resolveWait = null;
          };
          this.#loadWaiters.push(onLoad);
          return {
            isLoaded: () => loaded,
            wait: (timeoutMs) =>
              loaded
                ? Promise.resolve()
                : new Promise<void>((resolve) => {
                    const timer = setTimeout(() => {
                      resolveWait = null;
                      resolve();
                    }, timeoutMs);
                    resolveWait = () => {
                      clearTimeout(timer);
                      resolve();
                    };
                  }),
            cleanup: () => {
              const idx = this.#loadWaiters.indexOf(onLoad);
              if (idx >= 0) this.#loadWaiters.splice(idx, 1);
            },
          };
        },
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.pollIntervalMs !== undefined ? { pollIntervalMs: options.pollIntervalMs } : {}),
        now: this.#now,
      });
      await this.#refreshSessionSecrets();
      return result;
    } finally {
      this.#suppressRecording = false;
      this.#consoleLogs.length = 0;
      this.#networkMap.clear();
      this.#lastNavStatus = null;
    }
  }

  async navigate(rawUrl: string): Promise<NavigateResult> {
    this.#assertReady();
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new Error(`Invalid navigation URL: ${this.#redactor.redact(rawUrl)}`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Blocked navigation to disallowed protocol ${parsed.protocol}`);
    }
    if (!this.#access.isAllowedOrigin(parsed.href)) {
      throw new Error(
        `Navigation to ${parsed.origin} is outside allowed origins (${this.allowedOrigins.join(", ")})`,
      );
    }

    this.#lastNavStatus = null;
    const prevUrl = this.#currentUrl;
    let loadFired = false;
    let doneRef: (() => void) | null = null;
    const loadPromise = new Promise<void>((resolve) => {
      const done = () => {
        loadFired = true;
        resolve();
      };
      doneRef = done;
      this.#loadWaiters.push(done);
    });
    const removeWaiter = () => {
      if (doneRef === null) return;
      const idx = this.#loadWaiters.indexOf(doneRef);
      if (idx >= 0) this.#loadWaiters.splice(idx, 1);
      doneRef = null;
    };

    try {
      const navResult = await this.#transport.send(
        "Page.navigate",
        { url: parsed.href },
        this.#sessionId!,
      );
      if (typeof navResult.frameId === "string" && navResult.frameId !== "") {
        this.#mainFrameId = navResult.frameId;
      }
      if (typeof navResult.errorText === "string" && navResult.errorText !== "") {
        throw new Error(this.#redactor.redact(`Navigation failed: ${navResult.errorText}`));
      }
      // Preserve a redirected main-document URL already reported by Network.responseReceived.
      if (this.#currentUrl === prevUrl) {
        this.#currentUrl = parsed.href;
      }
      if (typeof navResult.status === "number") {
        this.#lastNavStatus = navResult.status;
      }

      // In real Chromium CDP, Page.navigate returns a `loaderId` before load completes;
      // wait for Page.loadEventFired with a cleared timeout so checkBuild() reads a loaded DOM.
      if (!loadFired && (this.#lastNavStatus === null || typeof navResult.loaderId === "string")) {
        let timer: NodeJS.Timeout | undefined;
        try {
          await Promise.race([
            loadPromise,
            new Promise<void>((resolve) => {
              timer = setTimeout(resolve, this.#navigationTimeoutMs);
            }),
          ]);
        } finally {
          if (timer !== undefined) clearTimeout(timer);
        }
      }
    } finally {
      removeWaiter();
      // Remove the one-shot storage seed script for the requested target origin regardless of
      // whether navigation succeeded, redirected off-origin, or timed out.
      const requestedOrigin = parsed.origin;
      const pendingScriptId = this.#pendingStorageScripts.get(requestedOrigin);
      if (pendingScriptId !== undefined && this.#sessionId !== null) {
        this.#pendingStorageScripts.delete(requestedOrigin);
        await this.#transport
          .send(
            "Page.removeScriptToEvaluateOnNewDocument",
            { identifier: pendingScriptId },
            this.#sessionId,
          )
          .catch(() => {});
      }
    }

    let build: BuildReading;
    if (this.#access.isAllowedOrigin(this.#currentUrl)) {
      await this.#refreshSessionSecrets();
      try {
        build = await this.checkBuild();
      } catch (err) {
        if (!this.#access.isAllowedOrigin(this.#currentUrl)) {
          build = this.#buildTracker.record({
            url: normalizeOrigin(this.#currentUrl),
            status: this.#lastNavStatus,
            metaContents: [],
          });
        } else {
          throw err;
        }
      }
    } else {
      // Off-origin redirect (e.g. SSO IdP / Cloudflare Access): do not evaluate scripts on third-party origin.
      build = this.#buildTracker.record({
        url: normalizeOrigin(this.#currentUrl),
        status: this.#lastNavStatus,
        metaContents: [],
      });
    }

    const finalOriginAllowed = this.#access.isAllowedOrigin(this.#currentUrl);
    let redirectedToLoginWall = false;
    if (finalOriginAllowed && this.#access.hiddenCredentialCount > 0) {
      const requestedPath = normalizePathname(parsed.href);
      const landedPath = normalizePathname(this.#currentUrl);
      if (requestedPath !== null && landedPath !== null && landedPath !== requestedPath) {
        if (SAME_ORIGIN_LOGIN_PATH_RE.test(landedPath)) {
          redirectedToLoginWall = true;
        } else {
          const hasVisiblePassword = await this.#evalValue<boolean>(
            `(() => {
              const inputs = Array.from(document.querySelectorAll('input[type="password"]'));
              return inputs.some((el) => {
                if (el.disabled) return false;
                const style = typeof getComputedStyle === "function" ? getComputedStyle(el) : null;
                if (style && (style.display === "none" || style.visibility === "hidden")) return false;
                return el.getClientRects().length > 0;
              });
            })()`,
          ).catch(() => false);
          if (hasVisiblePassword === true) {
            redirectedToLoginWall = true;
          }
        }
      }
    }
    const safeReturnedUrl = finalOriginAllowed
      ? this.#redactor.redactUrl(this.#currentUrl)
      : normalizeOrigin(this.#currentUrl);
    const bSummary = this.#buildTracker.summary();
    this.#replay.record({
      action: "navigate",
      url: safeReturnedUrl,
      detail: `status=${String(this.#lastNavStatus ?? "unknown")}`,
      buildSha: bSummary.checked_sha,
      buildState: bSummary.build_state,
    });
    return {
      url: safeReturnedUrl,
      status: this.#lastNavStatus,
      build,
      finalOriginAllowed,
      ...(redirectedToLoginWall ? { redirectedToLoginWall: true } : {}),
    };
  }

  async checkBuild(): Promise<BuildReading> {
    this.#assertReady();
    const tagLit = JSON.stringify(this.#buildTracker.metaTagName);
    const evaluated = await this.#evalValue<{ url?: string; contents?: string[] }>(
      `(() => ({
        url: location.href,
        contents: Array.from(document.querySelectorAll('meta'))
          .filter((m) => m.getAttribute('name') === ${tagLit})
          .map((m) => m.getAttribute('content') ?? ''),
      }))()`,
    );
    const url = typeof evaluated?.url === "string" && evaluated.url !== "" ? evaluated.url : this.#currentUrl;
    this.#currentUrl = url;
    const contents = Array.isArray(evaluated?.contents)
      ? evaluated.contents.filter((c): c is string => typeof c === "string")
      : [];
    return this.#buildTracker.record({
      url,
      status: this.#lastNavStatus,
      metaContents: contents,
    });
  }

  async snapshot(): Promise<AgentSnapshot> {
    this.#assertReady();
    this.#assertOriginAllowed(this.#currentUrl);
    await this.#refreshSessionSecrets();
    await this.checkBuild().catch(() => {});
    this.#assertOriginAllowed(this.#currentUrl);
    const raw = await this.#evalValue<{
      title?: string;
      url?: string;
      text?: string;
      interactive?: AgentSnapshot["interactive"];
    }>(SNAPSHOT_EXPR);

    const url = typeof raw?.url === "string" && raw.url !== "" ? raw.url : this.#currentUrl;
    this.#currentUrl = url;
    this.#assertOriginAllowed(url);
    const redactedUrl = this.#redactor.redactUrl(url);
    const summary = this.#buildTracker.summary();

    this.#replay.record({
      action: "snapshot",
      url,
      buildSha: summary.checked_sha,
      buildState: summary.build_state,
    });

    return {
      url: redactedUrl,
      title: this.#redactor.redact(typeof raw?.title === "string" ? raw.title : ""),
      text: this.#redactor.redact(typeof raw?.text === "string" ? raw.text : ""),
      interactive: this.#redactor.redactValue(Array.isArray(raw?.interactive) ? raw.interactive : []),
      build: summary,
    };
  }

  async click(selector: string): Promise<{ readonly ok: true; readonly url: string }> {
    this.#assertReady();
    this.#assertOriginAllowed(this.#currentUrl);
    assertSafeDomSelector(selector);
    const sel = JSON.stringify(selector);
    const ok = await this.#evalValue<boolean>(
      `(() => {
        const el = document.querySelector(${sel});
        if (!el) return false;
        const tag = el.tagName?.toUpperCase?.() ?? "";
        if (tag === "META" || tag === "SCRIPT" || tag === "STYLE" || tag === "LINK" || (tag === "INPUT" && el.type === "hidden")) return false;
        el.scrollIntoView({ block: 'center', inline: 'center' });
        el.click();
        return true;
      })()`,
    );
    if (ok !== true) {
      throw new Error(this.#redactor.redact(`Element not found or non-interactive for click: ${selector}`));
    }
    await this.#refreshSessionSecrets();
    const summary = this.#buildTracker.summary();
    this.#replay.record({
      action: "click",
      url: this.#currentUrl,
      target: selector,
      buildSha: summary.checked_sha,
      buildState: summary.build_state,
    });
    return { ok: true, url: this.#redactor.redactUrl(this.#currentUrl) };
  }

  async type(selector: string, text: string): Promise<{ readonly ok: true; readonly url: string }> {
    this.#assertReady();
    this.#assertOriginAllowed(this.#currentUrl);
    assertSafeDomSelector(selector);
    const sel = JSON.stringify(selector);
    const targetInfo = await this.#evalValue<{ ok: boolean; isPassword: boolean } | boolean>(
      `(() => {
        const el = document.querySelector(${sel});
        if (!el) return { ok: false, isPassword: false };
        const tag = el.tagName?.toUpperCase?.() ?? "";
        if (tag === "META" || tag === "SCRIPT" || tag === "STYLE" || (tag === "INPUT" && el.type === "hidden")) {
          return { ok: false, isPassword: false };
        }
        el.focus();
        return { ok: true, isPassword: tag === "INPUT" && el.type === "password" };
      })()`,
    );
    const ok = typeof targetInfo === "boolean" ? targetInfo : targetInfo?.ok === true;
    const isPassword = typeof targetInfo === "object" && targetInfo !== null && targetInfo.isPassword === true;
    if (!ok) {
      throw new Error(this.#redactor.redact(`Element not found or non-editable for type: ${selector}`));
    }
    await this.#transport.send("Input.insertText", { text }, this.#sessionId!);
    await this.#refreshSessionSecrets();
    const summary = this.#buildTracker.summary();
    this.#replay.record({
      action: "type",
      url: this.#currentUrl,
      target: selector,
      detail: isPassword ? "[REDACTED]" : this.#redactor.redact(text),
      buildSha: summary.checked_sha,
      buildState: summary.build_state,
    });
    return { ok: true, url: this.#redactor.redactUrl(this.#currentUrl) };
  }

  async press(key: string): Promise<{ readonly ok: true; readonly url: string }> {
    this.#assertReady();
    this.#assertOriginAllowed(this.#currentUrl);
    await this.#transport.send(
      "Input.dispatchKeyEvent",
      { type: "keyDown", key },
      this.#sessionId!,
    );
    await this.#transport.send(
      "Input.dispatchKeyEvent",
      { type: "keyUp", key },
      this.#sessionId!,
    );
    await this.#refreshSessionSecrets();
    const summary = this.#buildTracker.summary();
    this.#replay.record({
      action: "press",
      url: this.#currentUrl,
      target: key,
      buildSha: summary.checked_sha,
      buildState: summary.build_state,
    });
    return { ok: true, url: this.#redactor.redactUrl(this.#currentUrl) };
  }

  /**
   * Captures a Fieldstation-owned PNG screenshot, hashes it, optionally writes it to disk,
   * and WITHHOLDS its bytes from the agent if visible page text / open shadow roots /
   * non-password inputs display any registered secret.
   */
  async screenshot(label?: string): Promise<AgentScreenshotResult> {
    this.#assertReady();
    this.#assertOriginAllowed(this.#currentUrl);
    await this.#refreshSessionSecrets();
    // Refresh live location.href / build meta before capturing so off-origin drift is blocked fail-closed.
    await this.checkBuild().catch(() => {});
    this.#assertOriginAllowed(this.#currentUrl);

    let shown: string | undefined;
    try {
      shown = await this.#evalValue<string>(SHOWN_IN_FRAME_EXPR);
    } catch {
      shown = undefined;
    }
    // Fail closed: withhold screenshot whenever page inspection fails OR reveals a secret.
    const withheldReason =
      typeof shown !== "string"
        ? "unable to inspect page before screenshot"
        : this.#redactor.holds(shown)
          ? "page displays a session or credential secret"
          : null;

    const shot = await this.#transport.send(
      "Page.captureScreenshot",
      { format: "png" },
      this.#sessionId!,
    );
    const base64 = typeof shot.data === "string" ? shot.data : "";
    const bytes = Buffer.from(base64, "base64");
    const sha256 = sha256Bytes(bytes);
    const redactedUrl = this.#redactor.redactUrl(this.#currentUrl);
    const seq = String(this.#captures.length + 1).padStart(2, "0");
    const safeLabel =
      label !== undefined && label.trim() !== ""
        ? `-${label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24)}`
        : "";
    const filename = `${seq}${safeLabel}-${sha256.slice(0, 12)}.png`;
    let filePath: string | null = null;
    if (this.#capturesDir !== null) {
      mkdirSync(this.#capturesDir, { recursive: true, mode: 0o700 });
      filePath = join(this.#capturesDir, filename);
      writeFileSync(filePath, bytes, { mode: 0o600 });
    }

    const capture: HarnessCapture = {
      sha256,
      mediaType: "image/png",
      bytes,
      filename,
      filePath,
      url: redactedUrl,
      label: label !== undefined ? this.#redactor.redact(label) : null,
      withheldReason,
    };
    this.#captures.push(capture);

    const summary = this.#buildTracker.summary();
    this.#replay.record({
      action: "screenshot",
      url: this.#currentUrl,
      detail: label ?? null,
      buildSha: summary.checked_sha,
      buildState: summary.build_state,
      captureSha256: sha256,
      withheldReason,
    });

    return {
      sha256,
      url: redactedUrl,
      withheld: withheldReason !== null,
      withheldReason,
      imageBase64: withheldReason === null ? base64 : null,
    };
  }

  /** Re-redacts console entries on read so secrets rotated before harvest never leak. */
  consoleLogs(): readonly RedactedConsoleEntry[] {
    return this.#consoleLogs.map((e) => ({ ...e, text: this.#redactor.redact(e.text) }));
  }

  /** Re-redacts network summaries on read so secrets rotated before harvest never leak. */
  networkSummary(): readonly RedactedNetworkEntry[] {
    return [...this.#networkMap.values()].map((e) => ({
      ...e,
      url: this.#redactor.redactUrl(e.url),
    }));
  }

  buildSummary(): BuildStateSummary {
    return this.#buildTracker.summary();
  }

  captures(): readonly HarnessCapture[] {
    return [...this.#captures];
  }

  replayManifest(): ReplayManifest {
    return this.#replay.manifest();
  }

  /**
   * Evaluates whether at least one DOM element matching `selector` exists and is
   * visually rendered (excludes hidden/meta/script/style/link elements and zero-rect
   * or `display:none`/`visibility:hidden`/`opacity:0` nodes). Enforces the same
   * credential-blind selector fence as `click`/`type` (no `[...]` attribute selectors).
   */
  async hasVisibleSelector(selector: string): Promise<boolean> {
    this.#assertReady();
    this.#assertOriginAllowed(this.#currentUrl);
    assertSafeDomSelector(selector);
    const sel = JSON.stringify(selector);
    const evaluated = await this.#evalValue<{ valid?: unknown; visible?: unknown } | boolean>(
      `(() => {
        let els;
        try {
          els = Array.from(document.querySelectorAll(${sel}));
        } catch {
          return { valid: false, visible: false };
        }
        const visible = els.some((el) => {
          const tag = el.tagName?.toUpperCase?.() ?? "";
          if (tag === "META" || tag === "SCRIPT" || tag === "STYLE" || tag === "LINK" || (tag === "INPUT" && el.type === "hidden")) return false;
          for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
            if (cur.hidden === true) return false;
            const style = typeof getComputedStyle === "function" ? getComputedStyle(cur) : null;
            if (style && (style.display === "none" || style.visibility === "hidden" || style.visibility === "collapse" || parseFloat(style.opacity) === 0)) {
              return false;
            }
          }
          if (typeof el.getClientRects === "function") {
            const rects = el.getClientRects();
            if (rects.length === 0) return false;
            return Array.from(rects).some((r) => r.width > 0 && r.height > 0);
          }
          return true;
        });
        return { valid: true, visible };
      })()`,
    );
    if (typeof evaluated === "boolean") return evaluated;
    if (typeof evaluated === "object" && evaluated !== null) {
      if (evaluated.valid === false) {
        throw new Error(this.#redactor.redact(`Invalid CSS selector: ${selector}`));
      }
      if (typeof evaluated.visible === "boolean") {
        return evaluated.visible;
      }
    }
    throw new Error(this.#redactor.redact(`Unable to evaluate selector visibility: ${selector}`));
  }

  /**
   * Returns the current page URL with all session/credential tokens redacted.
   * When the browser has drifted off-origin (e.g. third-party IdP), returns origin-only
   * so third-party paths/query params never leak into assertions or local notes.
   */
  currentUrl(): string {
    if (this.#currentUrl === "" || this.#currentUrl === "about:blank") return this.#currentUrl;
    if (!this.#access.isAllowedOrigin(this.#currentUrl)) {
      const offOrigin = normalizeOrigin(this.#currentUrl);
      return offOrigin !== "null" ? offOrigin : "about:blank";
    }
    return this.#redactor.redactUrl(this.#currentUrl);
  }

  /** True when the current page URL belongs to `allowedOrigins` (or is `about:blank`). */
  isCurrentOriginAllowed(): boolean {
    if (this.#currentUrl === "" || this.#currentUrl === "about:blank") return true;
    return this.#access.isAllowedOrigin(this.#currentUrl);
  }

  /** Returns the latest recorded primary document HTTP status code, or null if unknown. */
  lastNavigationStatus(): number | null {
    return this.#lastNavStatus;
  }

  redactText(text: string): string {
    return this.#redactor.redact(text);
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    this.#pendingStorageScripts.clear();
    if (this.#browserContextId !== null) {
      await this.#transport
        .send("Target.disposeBrowserContext", { browserContextId: this.#browserContextId })
        .catch(() => {});
    }
    await this.#transport.close();
  }

  #assertReady(): void {
    if (this.#closed) throw new Error("Browser harness is closed");
    if (!this.#started || this.#sessionId === null) {
      throw new Error("Browser harness not started; call start() first");
    }
  }

  #assertOriginAllowed(url: string): void {
    if (url === "" || url === "about:blank") return;
    if (!this.#access.isAllowedOrigin(url)) {
      throw new Error(
        `Current page origin is outside allowed origins (${this.allowedOrigins.join(", ")})`,
      );
    }
  }

  async #evalValue<T>(expression: string): Promise<T | undefined> {
    const res = await this.#transport.send(
      "Runtime.evaluate",
      { expression, returnByValue: true, awaitPromise: false },
      this.#sessionId!,
    );
    if (res.exceptionDetails !== undefined) {
      throw new Error("Page script evaluation threw an exception");
    }
    const result = res.result as { value?: unknown } | undefined;
    return result?.value as T | undefined;
  }

  /**
   * Harvests newly written localStorage/sessionStorage/cookie secrets into `Redactor`
   * inside the harness process without ever exposing raw values to the agent.
   */
  async #refreshSessionSecrets(): Promise<void> {
    if (this.#sessionId === null) return;
    const storageItems = await this.#evalValue<{ name: string; value: string }[]>(
      STORAGE_SECRETS_EXPR,
    ).catch(() => undefined);
    const cookieRes =
      (await this.#transport
        .send(
          "Storage.getCookies",
          this.#browserContextId !== null ? { browserContextId: this.#browserContextId } : {},
        )
        .catch(() => undefined)) ??
      (await this.#transport
        .send("Network.getCookies", { urls: [...this.allowedOrigins] }, this.#sessionId)
        .catch(() => undefined));
    const cookies = Array.isArray(cookieRes?.cookies)
      ? (cookieRes.cookies as { value?: unknown }[])
          .filter((c): c is { value: string } => typeof c.value === "string")
          .map((c) => ({ value: c.value }))
      : [];
    const state: StoredState = {
      cookies,
      origins: [
        {
          localStorage: Array.isArray(storageItems) ? storageItems : [],
        },
      ],
    };
    this.#redactor.add(sessionSecrets(state));
  }
}
