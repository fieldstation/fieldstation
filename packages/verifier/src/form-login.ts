// Credential-blind HTML form sign-in over raw CDP (Issue #31).
//
// Executes strictly BEFORE the agent MCP bridge attaches (and before deterministic
// retest replay frames), using non-secret URL/selectors from `.fieldstation.json`
// paired with secrets from the OS keyring (`formLogin`).
//
// Security invariants:
// - Never echoes credentials (username, password, TOTP secret/code, extraFields) in errors.
// - Inserts secrets via CDP `Input.insertText` (never embedded in page JS eval expressions).
// - Caller (`CredentialBlindHarness.performFormLogin`) suppresses and clears all login-step
//   replay frames, console logs, network logs, and captures so zero login DOM or payloads
//   reach agents, `notes.json`, `replay.json`, or `fieldstation-evidence/1` bundles.

import { createHmac } from "node:crypto";

import { normalizeOrigin, type FormLoginCredentials } from "./harness/access.ts";
import type { CdpTransport } from "./harness/cdp-transport.ts";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const DEFAULT_FORM_LOGIN_TIMEOUT_MS = 15_000;
const DEFAULT_FORM_LOGIN_POLL_MS = 200;

/** Structural non-secret form login config (matches `@fieldstationsh/github`'s `FormLoginConfig`). */
export interface FormLoginProfileConfig {
  readonly url: string;
  readonly usernameSelector: string;
  readonly passwordSelector: string;
  readonly submitSelector: string;
  readonly postLoginUrl?: string;
  readonly postLoginSelector?: string;
  readonly totpSelector?: string;
  readonly extraFieldSelectors?: Readonly<Record<string, string>>;
}

export class FormLoginError extends Error {
  readonly code:
    | "invalid-config"
    | "missing-credentials"
    | "navigation-failed"
    | "selector-not-found"
    | "auth-rejected"
    | "post-login-timeout";

  constructor(
    code: FormLoginError["code"],
    message: string,
  ) {
    super(message);
    this.name = "FormLoginError";
    this.code = code;
  }
}

/** Decodes a standard RFC 4648 Base32 secret into raw bytes. */
export function decodeBase32(raw: string): Buffer {
  const cleaned = raw.replace(/[\s-]+/g, "").replace(/=+$/, "").toUpperCase();
  if (cleaned.length === 0) {
    throw new FormLoginError("missing-credentials", "TOTP secret is empty");
  }
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]!);
    if (idx === -1) {
      throw new FormLoginError("missing-credentials", "TOTP secret is not valid Base32");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  if (bytes.length === 0) {
    throw new FormLoginError("missing-credentials", "TOTP secret decoded to 0 bytes");
  }
  return Buffer.from(bytes);
}

/** Computes a standard 6-digit RFC 6238 SHA-1 TOTP code (30-second step). */
export function generateTotp(base32Secret: string, nowMs = Date.now(), stepSeconds = 30): string {
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    throw new FormLoginError("invalid-config", "Invalid clock timestamp for TOTP generation");
  }
  const key = decodeBase32(base32Secret);
  const counter = BigInt(Math.floor(nowMs / 1000 / stepSeconds));
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(counter);
  const digest = createHmac("sha1", key).update(buf).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

export interface ExecuteFormLoginOptions {
  readonly transport: CdpTransport;
  readonly sessionId: string;
  readonly allowedOrigins: readonly string[];
  readonly config: FormLoginProfileConfig;
  readonly credentials: FormLoginCredentials;
  readonly registerSecrets: (secrets: readonly string[]) => void;
  readonly getLastDocStatus: () => { readonly status: number | null; readonly url: string };
  readonly resetLastDocStatus: () => void;
  readonly setMainFrameId?: (frameId: string) => void;
  /** Registers a load waiter BEFORE `Page.navigate` to eliminate fast-load race conditions. */
  readonly prepareLoadWait: () => {
    readonly isLoaded: () => boolean;
    readonly wait: (timeoutMs: number) => Promise<void>;
    readonly cleanup: () => void;
  };
  readonly timeoutMs?: number;
  readonly pollIntervalMs?: number;
  readonly now?: () => string;
}

/** Segment-boundary URL matcher for post-login verification (`/` matches exact root only). */
export function matchesPostLoginUrl(observedHref: string, expectedPostLoginUrl: string): boolean {
  try {
    const obs = new URL(observedHref);
    const exp = new URL(expectedPostLoginUrl);
    if (obs.origin !== exp.origin) return false;
    if (exp.pathname === "/") return obs.pathname === "/";
    const normExp = exp.pathname.endsWith("/") ? exp.pathname.slice(0, -1) : exp.pathname;
    return obs.pathname === normExp || obs.pathname.startsWith(`${normExp}/`);
  } catch {
    return false;
  }
}

export interface FormLoginResult {
  readonly finalOrigin: string;
  readonly status: number | null;
}

async function evalValue<T>(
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

async function focusAndFillViaCdp(
  transport: CdpTransport,
  sessionId: string,
  selector: string,
  fieldLabel: string,
  value: string,
): Promise<void> {
  const selLit = JSON.stringify(selector);
  const focused = await evalValue<boolean>(
    transport,
    sessionId,
    `(() => {
      const el = document.querySelector(${selLit});
      if (!el) return false;
      const tag = el.tagName ? el.tagName.toUpperCase() : "";
      if (tag !== "INPUT" && tag !== "TEXTAREA") return false;
      if (tag === "INPUT" && String(el.type || "").toLowerCase() === "hidden") return false;
      if (el.disabled || el.readOnly) return false;
      el.focus();
      if (document.activeElement !== el) return false;
      if ("value" in el) {
        const proto = tag === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
        if (setter) setter.call(el, "");
        else el.value = "";
      }
      return true;
    })()`,
  );
  if (focused !== true) {
    throw new FormLoginError(
      "selector-not-found",
      `Form login ${fieldLabel} selector ${JSON.stringify(selector)} was not found or is not editable`,
    );
  }
  await transport.send("Input.insertText", { text: value }, sessionId);
  await evalValue<void>(
    transport,
    sessionId,
    `(() => {
      const el = document.querySelector(${selLit});
      if (!el) return;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    })()`,
  ).catch(() => {});
}

function buildProbeExpr(selector: string | null): string {
  const selLit = selector !== null ? JSON.stringify(selector) : "null";
  return `(() => ({
    origin: typeof location === "object" && location ? String(location.origin ?? "") : "",
    href: typeof location === "object" && location ? String(location.href ?? "") : "",
    selectorPresent: ${selLit} === null ? true : (typeof document === "object" && document ? document.querySelector(${selLit}) !== null : false),
  }))()`;
}

async function probePage(
  transport: CdpTransport,
  sessionId: string,
  selector: string | null,
): Promise<{ origin: string; href: string; selectorPresent: boolean } | undefined> {
  const raw = await evalValue<{
    origin?: unknown;
    href?: unknown;
    selectorPresent?: unknown;
  }>(transport, sessionId, buildProbeExpr(selector)).catch(() => undefined);
  if (raw === undefined) return undefined;
  return {
    origin: typeof raw.origin === "string" ? normalizeOrigin(raw.origin) : "null",
    href: typeof raw.href === "string" ? raw.href : "",
    selectorPresent: raw.selectorPresent === true,
  };
}

async function clickSubmitSelector(
  transport: CdpTransport,
  sessionId: string,
  submitSelector: string,
): Promise<void> {
  const submitSelLit = JSON.stringify(submitSelector);
  const clicked = await evalValue<boolean>(
    transport,
    sessionId,
    `(() => {
      const el = document.querySelector(${submitSelLit});
      if (!el) return false;
      const tag = el.tagName ? el.tagName.toUpperCase() : "";
      if (tag === "META" || tag === "SCRIPT" || tag === "STYLE" || tag === "LINK") return false;
      if (el.disabled) return false;
      el.scrollIntoView({ block: "center", inline: "center" });
      el.click();
      return true;
    })()`,
  );
  if (clicked !== true) {
    throw new FormLoginError(
      "selector-not-found",
      `Form login submit selector ${JSON.stringify(submitSelector)} was not found or is disabled`,
    );
  }
}

async function waitForNextStepSelector(options: {
  readonly transport: CdpTransport;
  readonly sessionId: string;
  readonly allowedSet: ReadonlySet<string>;
  readonly selector: string;
  readonly fieldLabel: string;
  readonly getLastDocStatus: ExecuteFormLoginOptions["getLastDocStatus"];
  readonly deadline: number;
  readonly pollIntervalMs: number;
}): Promise<void> {
  const selLit = JSON.stringify(options.selector);
  const checkExpr = `(() => {
    const origin = typeof location === "object" && location ? String(location.origin ?? "") : "";
    const el = typeof document === "object" && document ? document.querySelector(${selLit}) : null;
    if (!el) return { origin, editable: false };
    const tag = el.tagName ? el.tagName.toUpperCase() : "";
    const editable =
      (tag === "INPUT" || tag === "TEXTAREA") &&
      !(tag === "INPUT" && String(el.type || "").toLowerCase() === "hidden") &&
      !el.disabled &&
      !el.readOnly;
    return { origin, editable };
  })()`;

  while (Date.now() <= options.deadline) {
    const doc = options.getLastDocStatus();
    if (doc.status !== null && (doc.status === 401 || doc.status === 403 || doc.status >= 400)) {
      throw new FormLoginError(
        doc.status === 401 || doc.status === 403 ? "auth-rejected" : "navigation-failed",
        `Form sign-in was rejected by server (HTTP ${doc.status})`,
      );
    }
    const docOrigin = doc.url !== "" ? normalizeOrigin(doc.url) : "null";
    if (docOrigin !== "null" && !options.allowedSet.has(docOrigin)) {
      throw new FormLoginError(
        "auth-rejected",
        `Form sign-in redirected to non-allowlisted origin ${docOrigin}`,
      );
    }

    const res = await evalValue<{ origin?: unknown; editable?: unknown }>(
      options.transport,
      options.sessionId,
      checkExpr,
    ).catch(() => undefined);
    if (res !== undefined) {
      const obsOrigin = typeof res.origin === "string" ? normalizeOrigin(res.origin) : "null";
      if (obsOrigin !== "null" && !options.allowedSet.has(obsOrigin)) {
        throw new FormLoginError(
          "auth-rejected",
          `Form sign-in redirected to non-allowlisted origin ${obsOrigin}`,
        );
      }
      if (options.allowedSet.has(obsOrigin) && res.editable === true) {
        return;
      }
    } else {
      // Fallback for minimal mock transports that only implement `selectorPresent` probes
      const probe = await probePage(options.transport, options.sessionId, options.selector);
      if (probe !== undefined) {
        if (probe.origin !== "null" && !options.allowedSet.has(probe.origin)) {
          throw new FormLoginError(
            "auth-rejected",
            `Form sign-in redirected to non-allowlisted origin ${probe.origin}`,
          );
        }
        if (options.allowedSet.has(probe.origin) && probe.selectorPresent) {
          return;
        }
      }
    }

    if (Date.now() >= options.deadline) break;
    await new Promise<void>((r) =>
      setTimeout(r, Math.min(options.pollIntervalMs, Math.max(10, options.deadline - Date.now()))),
    );
  }

  throw new FormLoginError(
    "selector-not-found",
    `Form login ${options.fieldLabel} selector ${JSON.stringify(options.selector)} did not appear on an allowlisted origin after submitting the previous step`,
  );
}

/**
 * Executes a declarative HTML form sign-in step on an already-started CDP session.
 * Supports single-step forms as well as multi-step flows (username -> password,
 * credentials -> TOTP 2FA). Fails closed on any missing selector, 401/403/4xx/5xx
 * response, off-origin redirect, or missing post-login indicator.
 */
export async function executeFormLoginStep(
  options: ExecuteFormLoginOptions,
): Promise<FormLoginResult> {
  const allowedSet = new Set(
    options.allowedOrigins.map(normalizeOrigin).filter((o) => o !== "null"),
  );
  if (allowedSet.size === 0) {
    throw new FormLoginError("invalid-config", "Form login requires at least one allowlisted http(s) origin");
  }

  let parsedLoginUrl: URL;
  try {
    parsedLoginUrl = new URL(options.config.url);
  } catch {
    throw new FormLoginError("invalid-config", "Form login url must be a valid http(s) URL");
  }
  if (!allowedSet.has(parsedLoginUrl.origin)) {
    throw new FormLoginError(
      "invalid-config",
      `Form login url origin ${parsedLoginUrl.origin} is outside allowed origins`,
    );
  }

  let postLoginPrefix: string | null = null;
  if (options.config.postLoginUrl !== undefined) {
    let parsedPost: URL;
    try {
      parsedPost = new URL(options.config.postLoginUrl);
    } catch {
      throw new FormLoginError("invalid-config", "Form login postLoginUrl must be a valid http(s) URL");
    }
    if (!allowedSet.has(parsedPost.origin)) {
      throw new FormLoginError(
        "invalid-config",
        `Form login postLoginUrl origin ${parsedPost.origin} is outside allowed origins`,
      );
    }
    postLoginPrefix = parsedPost.href;
  }

  const postLoginSelector = options.config.postLoginSelector ?? null;
  if (postLoginPrefix === null && postLoginSelector === null) {
    throw new FormLoginError(
      "invalid-config",
      "Form login config requires postLoginUrl or postLoginSelector to verify sign-in succeeded",
    );
  }

  // Validate required keyring fields BEFORE navigating or touching the DOM.
  if (options.config.totpSelector !== undefined) {
    if (!options.credentials.totpSecret) {
      throw new FormLoginError(
        "missing-credentials",
        "Profile configures formLogin.totpSelector, but the credential slot has no formLogin.totpSecret",
      );
    }
    // Validate Base32 seed upfront; generate the time-sensitive TOTP code right before filling.
    decodeBase32(options.credentials.totpSecret);
  }

  const extraFieldsToFill: { readonly name: string; readonly selector: string; readonly value: string }[] = [];
  for (const [name, selector] of Object.entries(options.config.extraFieldSelectors ?? {})) {
    const val = options.credentials.extraFields?.[name];
    if (typeof val !== "string" || val === "") {
      throw new FormLoginError(
        "missing-credentials",
        `Profile configures extra field ${JSON.stringify(name)}, but the credential slot has no formLogin.extraFields.${name}`,
      );
    }
    extraFieldsToFill.push({ name, selector, value: val });
  }

  // Register static secret inputs with Redactor before interacting with the page.
  const secretBatch: string[] = [options.credentials.password];
  if (options.credentials.totpSecret) secretBatch.push(options.credentials.totpSecret);
  for (const ef of extraFieldsToFill) secretBatch.push(ef.value);
  options.registerSecrets(secretBatch);

  const timeoutMs = options.timeoutMs ?? DEFAULT_FORM_LOGIN_TIMEOUT_MS;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_FORM_LOGIN_POLL_MS;
  const deadline = Date.now() + timeoutMs;

  // 1. Navigate to the login page on the allowlisted origin (arm load waiter BEFORE Page.navigate).
  options.resetLastDocStatus();
  const loadHandle = options.prepareLoadWait();
  try {
    const navRes = await options.transport.send(
      "Page.navigate",
      { url: parsedLoginUrl.href },
      options.sessionId,
    );
    if (typeof navRes.frameId === "string" && navRes.frameId !== "") {
      options.setMainFrameId?.(navRes.frameId);
    }
    if (typeof navRes.errorText === "string" && navRes.errorText !== "") {
      throw new FormLoginError("navigation-failed", "Failed to load login page");
    }
    const initialDoc = options.getLastDocStatus();
    if (!loadHandle.isLoaded() && (initialDoc.status === null || typeof navRes.loaderId === "string")) {
      await loadHandle.wait(timeoutMs);
    }
  } finally {
    loadHandle.cleanup();
  }
  const afterLoadDoc = options.getLastDocStatus();
  if (afterLoadDoc.status !== null && afterLoadDoc.status >= 400) {
    throw new FormLoginError(
      afterLoadDoc.status === 401 || afterLoadDoc.status === 403 ? "auth-rejected" : "navigation-failed",
      `Login page returned HTTP ${afterLoadDoc.status}`,
    );
  }
  const landedLoginOrigin = normalizeOrigin(afterLoadDoc.url || parsedLoginUrl.href);
  if (landedLoginOrigin !== "null" && !allowedSet.has(landedLoginOrigin)) {
    throw new FormLoginError(
      "auth-rejected",
      `Login page redirected to non-allowlisted origin ${landedLoginOrigin}`,
    );
  }

  const assertCurrentOriginAllowed = async (): Promise<void> => {
    const probe = await probePage(options.transport, options.sessionId, null);
    if (probe !== undefined && probe.origin !== "null" && !allowedSet.has(probe.origin)) {
      throw new FormLoginError(
        "auth-rejected",
        `Form sign-in redirected to non-allowlisted origin ${probe.origin}`,
      );
    }
  };

  // 2. Fill username, then try filling password directly (single-step fast path).
  //    If passwordSelector is not yet present on step 1, submit step 1 and wait for the password step.
  await focusAndFillViaCdp(
    options.transport,
    options.sessionId,
    options.config.usernameSelector,
    "username",
    options.credentials.username,
  );

  const filledExtras = new Set<string>();
  const tryFillExtra = async (ef: { readonly name: string; readonly selector: string; readonly value: string }): Promise<boolean> => {
    if (filledExtras.has(ef.name)) return true;
    try {
      await focusAndFillViaCdp(
        options.transport,
        options.sessionId,
        ef.selector,
        `extra field ${ef.name}`,
        ef.value,
      );
      filledExtras.add(ef.name);
      return true;
    } catch (err) {
      if (err instanceof FormLoginError && err.code === "selector-not-found") return false;
      throw err;
    }
  };

  try {
    await focusAndFillViaCdp(
      options.transport,
      options.sessionId,
      options.config.passwordSelector,
      "password",
      options.credentials.password,
    );
  } catch (err) {
    if (!(err instanceof FormLoginError) || err.code !== "selector-not-found") throw err;
    for (const ef of extraFieldsToFill) await tryFillExtra(ef);
    options.resetLastDocStatus();
    await clickSubmitSelector(options.transport, options.sessionId, options.config.submitSelector);
    await waitForNextStepSelector({
      transport: options.transport,
      sessionId: options.sessionId,
      allowedSet,
      selector: options.config.passwordSelector,
      fieldLabel: "password",
      getLastDocStatus: options.getLastDocStatus,
      deadline,
      pollIntervalMs,
    });
    await assertCurrentOriginAllowed();
    await focusAndFillViaCdp(
      options.transport,
      options.sessionId,
      options.config.passwordSelector,
      "password",
      options.credentials.password,
    );
  }

  for (const ef of extraFieldsToFill) await tryFillExtra(ef);

  // 3. Optional TOTP (same page OR 2nd-step challenge page after submitting username+password).
  if (options.config.totpSelector !== undefined && options.credentials.totpSecret) {
    const nowMs1 = options.now !== undefined ? Date.parse(options.now()) : Date.now();
    const totpCode1 = generateTotp(options.credentials.totpSecret, nowMs1);
    options.registerSecrets([totpCode1]);
    try {
      await focusAndFillViaCdp(
        options.transport,
        options.sessionId,
        options.config.totpSelector,
        "TOTP",
        totpCode1,
      );
    } catch (err) {
      if (!(err instanceof FormLoginError) || err.code !== "selector-not-found") throw err;
      options.resetLastDocStatus();
      await clickSubmitSelector(options.transport, options.sessionId, options.config.submitSelector);
      await waitForNextStepSelector({
        transport: options.transport,
        sessionId: options.sessionId,
        allowedSet,
        selector: options.config.totpSelector,
        fieldLabel: "TOTP",
        getLastDocStatus: options.getLastDocStatus,
        deadline,
        pollIntervalMs,
      });
      await assertCurrentOriginAllowed();
      for (const ef of extraFieldsToFill) await tryFillExtra(ef);
      const nowMs2 = options.now !== undefined ? Date.parse(options.now()) : Date.now();
      const totpCode2 = generateTotp(options.credentials.totpSecret, nowMs2);
      options.registerSecrets([totpCode2]);
      await focusAndFillViaCdp(
        options.transport,
        options.sessionId,
        options.config.totpSelector,
        "TOTP",
        totpCode2,
      );
    }
  }

  // Fail closed if any configured extra field was never found on any step.
  for (const ef of extraFieldsToFill) {
    if (!filledExtras.has(ef.name)) {
      await focusAndFillViaCdp(
        options.transport,
        options.sessionId,
        ef.selector,
        `extra field ${ef.name}`,
        ef.value,
      );
      filledExtras.add(ef.name);
    }
  }

  const preSubmitProbe = await probePage(options.transport, options.sessionId, postLoginSelector);
  const preSubmitHref = preSubmitProbe?.href || parsedLoginUrl.href;
  const postSelectorAlreadyPresent =
    postLoginSelector !== null && preSubmitProbe?.selectorPresent === true;

  // 4. Submit final step and verify an actual post-submit transition to the configured post-login indicator.
  options.resetLastDocStatus();
  await clickSubmitSelector(options.transport, options.sessionId, options.config.submitSelector);

  while (Date.now() <= deadline) {
    const doc = options.getLastDocStatus();
    if (doc.status !== null && (doc.status === 401 || doc.status === 403 || doc.status >= 400)) {
      throw new FormLoginError(
        doc.status === 401 || doc.status === 403 ? "auth-rejected" : "navigation-failed",
        `Form sign-in was rejected by server (HTTP ${doc.status})`,
      );
    }
    const docOrigin = doc.url !== "" ? normalizeOrigin(doc.url) : "null";
    if (docOrigin !== "null" && !allowedSet.has(docOrigin)) {
      throw new FormLoginError(
        "auth-rejected",
        `Form sign-in redirected to non-allowlisted origin ${docOrigin}`,
      );
    }

    const probe = await probePage(options.transport, options.sessionId, postLoginSelector);

    if (probe !== undefined) {
      if (probe.origin !== "null" && !allowedSet.has(probe.origin)) {
        throw new FormLoginError(
          "auth-rejected",
          `Form sign-in redirected to non-allowlisted origin ${probe.origin}`,
        );
      }
      const originOk = allowedSet.has(probe.origin);
      const urlOk = postLoginPrefix === null || matchesPostLoginUrl(probe.href, postLoginPrefix);
      const selOk = postLoginSelector === null || probe.selectorPresent;
      const observedTransition =
        doc.status !== null ||
        probe.href !== preSubmitHref ||
        (postLoginSelector !== null && !postSelectorAlreadyPresent && probe.selectorPresent);
      if (originOk && urlOk && selOk && observedTransition) {
        return { finalOrigin: probe.origin, status: doc.status };
      }
    }

    if (Date.now() >= deadline) break;
    await new Promise<void>((r) => setTimeout(r, Math.min(pollIntervalMs, Math.max(10, deadline - Date.now()))));
  }

  throw new FormLoginError(
    "post-login-timeout",
    "Form sign-in did not reach the configured post-login URL/selector within timeout",
  );
}
