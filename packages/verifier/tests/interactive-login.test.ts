import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { PassThrough } from "node:stream";
import { describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  gradeEvidenceBundle,
  sealEvidenceBundle,
} from "@fieldstationsh/core";

import {
  AccessController,
  CredentialBlindHarness,
  MemorySecretStore,
  REPLAY_MANIFEST_SCHEMA,
  SHOWN_IN_FRAME_EXPR,
  SecretStoreError,
  SessionExpiredError,
  captureInteractiveLoginSession,
  cookieDomainMatchesHost,
  detectSessionRejection,
  filterOriginScopedCookies,
  inspectAccessInKeyring,
  loadAccessFromKeyring,
  parseDurationSeconds,
  parseLoginTimeoutSeconds,
  resolveRunNotes,
  runDeterministicRetest,
  saveAccessToKeyring,
  waitForInteractiveLine,
  type CdpEventListener,
  type CdpTransport,
  type RawCdpCookie,
} from "../src/index.ts";

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const C1 = "1".repeat(40);
const C2 = "2".repeat(40);

class InteractiveMockTransport implements CdpTransport {
  readonly calls: { method: string; params: Record<string, unknown> }[] = [];
  closed = false;
  currentUrl = "about:blank";
  selectorMatched = false;
  cookies: RawCdpCookie[] = [];
  localStorage: Record<string, string> = {};
  sessionStorage: Record<string, string> = {};
  extraTargets: { targetId: string; type: string; url: string }[] = [];
  extraTargetOrigin?: string;
  extraTargetLocalStorage: Record<string, string> = {};

  async send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    this.calls.push({ method, params });
    if (method === "Target.getTargets") {
      return {
        targetInfos: [
          { targetId: "page-1", type: "page", url: this.currentUrl },
          ...this.extraTargets,
        ],
      };
    }
    if (method === "Target.attachToTarget") {
      const tid = String(params.targetId ?? "page-1");
      return { sessionId: `sid-${tid}` };
    }
    if (method === "Page.navigate") {
      this.currentUrl = String(params.url ?? "about:blank");
      return { frameId: "frame-1" };
    }
    if (method === "Network.getCookies" || method === "Storage.getCookies") {
      return { cookies: this.cookies };
    }
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression ?? "");
      const isExtra = sessionId !== undefined && sessionId !== "sid-page-1";
      const url = isExtra && this.extraTargetOrigin ? `${this.extraTargetOrigin}/callback` : this.currentUrl;
      let origin = "null";
      try {
        origin = new URL(url).origin;
      } catch {
        // ignore
      }
      if (expr.includes("localStorage") && expr.includes("sessionStorage")) {
        return {
          result: {
            value: {
              origin,
              href: url,
              localStorage: isExtra ? this.extraTargetLocalStorage : this.localStorage,
              sessionStorage: isExtra ? {} : this.sessionStorage,
            },
          },
        };
      }
      if (expr.includes("selectorPresent")) {
        return {
          result: {
            value: {
              origin,
              href: url,
              selectorPresent: this.selectorMatched,
            },
          },
        };
      }
    }
    return {};
  }

  on(): void {}

  async close(): Promise<void> {
    this.closed = true;
  }
}

class HarnessFlowTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  readonly calls: { method: string; params: Record<string, unknown> }[] = [];
  pageUrl = "about:blank";
  navStatus = 200;
  redirectTo: string | null = null;
  shownText = "Dashboard loaded cleanly";
  snapshotText = "Dashboard loaded cleanly";
  metaSha: string | null = C2;
  scriptCounter = 0;

  async send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    this.calls.push({ method, params });
    if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
    if (method === "Target.createTarget") return { targetId: "tgt-1" };
    if (method === "Target.attachToTarget") return { sessionId: "sid-1" };
    if (method === "Page.addScriptToEvaluateOnNewDocument") {
      return { identifier: `seed-${++this.scriptCounter}` };
    }
    if (method === "Page.navigate") {
      this.pageUrl = this.redirectTo ?? String(params.url ?? "about:blank");
      this.emit(
        "Network.responseReceived",
        {
          requestId: "doc-1",
          frameId: "frame-1",
          type: "Document",
          response: { url: this.pageUrl, status: this.navStatus },
        },
        sessionId,
      );
      return { frameId: "frame-1" };
    }
    if (method === "Storage.getCookies" || method === "Network.getCookies") {
      return { cookies: [] };
    }
    if (method === "Page.captureScreenshot") {
      return { data: Buffer.from("png-bytes").toString("base64") };
    }
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression ?? "");
      if (expr === SHOWN_IN_FRAME_EXPR) return { result: { value: this.shownText } };
      if (expr.includes("querySelectorAll('meta')")) {
        return {
          result: {
            value: {
              url: this.pageUrl,
              contents: this.metaSha !== null ? [this.metaSha] : [],
            },
          },
        };
      }
      if (expr.includes("localStorage.length")) return { result: { value: [] } };
      if (expr.includes("document.querySelectorAll(\"a[href]")) {
        return {
          result: {
            value: { title: "App", url: this.pageUrl, text: this.snapshotText, interactive: [] },
          },
        };
      }
    }
    return {};
  }

  on(method: string, listener: CdpEventListener, sessionId = "*"): void {
    const key = `${sessionId}:${method}`;
    const list = this.#listeners.get(key) ?? [];
    list.push(listener);
    this.#listeners.set(key, list);
  }

  emit(method: string, params: Record<string, unknown>, sessionId?: string): void {
    for (const fn of this.#listeners.get(`${sessionId ?? ""}:${method}`) ?? []) fn(params, sessionId);
    for (const fn of this.#listeners.get(`*:${method}`) ?? []) fn(params, sessionId);
  }

  async close(): Promise<void> {}
}

describe("interactive SSO/MFA/Cloudflare session capture (#30)", () => {
  test("strictly filters cookies to allowlisted origins, drops IdP/expired/invalid cookies, prevents parent shadowing, and stamps host-only URLs", () => {
    assert.equal(cookieDomainMatchesHost("staging.example.com", "staging.example.com"), true);
    assert.equal(cookieDomainMatchesHost(".example.com", "staging.example.com"), true);
    assert.equal(cookieDomainMatchesHost("example.com", "staging.example.com"), false);
    assert.equal(cookieDomainMatchesHost("acme.okta.com", "staging.example.com"), false);
    // RFC 6265 §5.1.3: reject single-label TLDs and IP suffix matching
    assert.equal(cookieDomainMatchesHost(".com", "staging.example.com"), false);
    assert.equal(cookieDomainMatchesHost(".1", "127.0.0.1"), false);

    const nowSec = Math.floor(Date.parse("2026-12-23T12:00:00Z") / 1000);
    const raw: RawCdpCookie[] = [
      // Parent-domain cookie arrives BEFORE exact-host cookie with same name & path: exact host must win
      {
        name: "sid",
        value: "parent-tossed-cookie-must-lose",
        domain: ".example.com",
        path: "/app",
        httpOnly: true,
        secure: true,
        sameSite: "Lax",
        expires: nowSec + 3600,
      },
      {
        name: "sid",
        value: "staging-session-secret-1234",
        domain: "staging.example.com",
        path: "/app",
        httpOnly: true,
        secure: true,
        sameSite: "Lax",
        expires: nowSec + 3600,
      },
      {
        name: "CF_Authorization",
        value: "cf-access-jwt-secret-9999",
        domain: ".example.com",
        path: "//evil.com",
        httpOnly: true,
        secure: true,
        sameSite: "None",
        expires: nowSec + 7200,
      },
      {
        name: "insecure_none",
        value: "must-drop-samesite-none-without-secure",
        domain: "staging.example.com",
        path: "/",
        secure: false,
        sameSite: "None",
        expires: nowSec + 3600,
      },
      {
        name: "subsecond_exp",
        value: "expires-at-nowsec-after-floor",
        domain: "staging.example.com",
        path: "/",
        expires: nowSec + 0.5,
      },
      {
        name: "okta_sid",
        value: "okta-idp-secret-must-not-capture",
        domain: "acme.okta.com",
        path: "/",
        httpOnly: true,
        secure: true,
        expires: nowSec + 7200,
      },
      {
        name: "expired_sid",
        value: "already-expired-cookie-123",
        domain: "staging.example.com",
        path: "/",
        expires: nowSec - 60,
      },
      {
        name: "sibling_sid",
        value: "other-subdomain-cookie-123",
        domain: "admin.example.com",
        path: "/",
        expires: nowSec + 3600,
      },
    ];

    const filtered = filterOriginScopedCookies(raw, ["https://staging.example.com"], nowSec);
    assert.equal(filtered.length, 2);
    assert.deepEqual(
      filtered.map((c) => ({ name: c.name, value: c.value, url: c.url, expires: c.expires })),
      [
        { name: "sid", value: "staging-session-secret-1234", url: "https://staging.example.com/app", expires: nowSec + 3600 },
        { name: "CF_Authorization", value: "cf-access-jwt-secret-9999", url: "https://staging.example.com/", expires: nowSec + 7200 },
      ],
    );

    // Timeout parser enforces <= 1h to avoid 32-bit setTimeout overflow
    assert.equal(parseLoginTimeoutSeconds("10m"), 600);
    assert.throws(() => parseLoginTimeoutSeconds("25d"), /between 10s and 1h/);
  });

  test("waitForInteractiveLine resolves cleanly on Enter, rejects on EOF, and resolves cleanly on abort", async () => {
    const enterStream = new PassThrough();
    const ac1 = new AbortController();
    const pEnter = waitForInteractiveLine(enterStream, ac1.signal);
    enterStream.write("\n");
    await pEnter;

    const eofStream = new PassThrough();
    const ac2 = new AbortController();
    const pEof = waitForInteractiveLine(eofStream, ac2.signal);
    eofStream.end();
    await assert.rejects(() => pEof, /cancelled before confirmation/);

    const abortStream = new PassThrough();
    const ac3 = new AbortController();
    const pAbort = waitForInteractiveLine(abortStream, ac3.signal);
    ac3.abort();
    await pAbort;
  });

  test("captures origin-scoped cookies and web storage with TTL-capped expiry, excluding IdP state", async () => {
    const nowIso = "2026-12-23T12:00:00Z";
    const nowSec = Math.floor(Date.parse(nowIso) / 1000);
    const transport = new InteractiveMockTransport();
    transport.cookies = [
      {
        name: "staging_session",
        value: "session-cookie-secret-abcd",
        domain: "staging.example.com",
        path: "/dashboard",
        httpOnly: true,
        secure: true,
        sameSite: "Lax",
        expires: nowSec + 8 * 3600,
      },
      {
        name: "okta_session",
        value: "okta-secret-never-store",
        domain: "acme.okta.com",
        path: "/",
        expires: nowSec + 8 * 3600,
      },
    ];
    transport.localStorage = {
      auth_token: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJxYSJ9.signature12345",
      theme: "dark",
    };
    transport.sessionStorage = {
      csrf_token: "csrf-secret-value-5678",
    };

    const result = await captureInteractiveLoginSession({
      transport,
      allowedOrigins: ["https://staging.example.com"],
      startUrl: "https://staging.example.com/dashboard",
      ttlSeconds: parseDurationSeconds("2h", "--ttl"),
      waitForUserReady: async () => {
        // Simulate user returning from Okta SSO to the staging origin before pressing Enter
        transport.currentUrl = "https://staging.example.com/dashboard";
      },
      now: () => nowIso,
    });

    assert.equal(transport.closed, true, "visible browser must close after capture");
    assert.equal(result.cookieCount, 1);
    assert.equal(result.storageOriginCount, 1);
    assert.equal(result.storageKeyCount, 3);
    assert.equal(result.hiddenCredentialCount, 2);
    assert.equal(result.expiresAt, "2026-12-23T14:00:00Z", "TTL cap must bound expiry");
    assert.equal(result.access.session?.source, "interactive-login");
    assert.equal(result.access.cookies?.[0]?.name, "staging_session");
    assert.equal(result.access.cookies?.[0]?.url, "https://staging.example.com/dashboard");
    assert.equal(
      JSON.stringify(result.access).includes("okta-secret-never-store"),
      false,
      "IdP cookies must never be stored",
    );
  });

  test("auto-completes via --post-login-url and --post-login-selector once SSO redirects back", async () => {
    const nowIso = "2026-12-23T12:00:00Z";
    const nowSec = Math.floor(Date.parse(nowIso) / 1000);
    const transport = new InteractiveMockTransport();
    transport.cookies = [
      {
        name: "session_id",
        value: "auto-complete-secret-9999",
        domain: "staging.example.com",
        path: "/",
        expires: nowSec + 3600,
      },
    ];

    // Simulate redirect to Okta first, then returning to /app with target selector visible
    setTimeout(() => {
      transport.currentUrl = "https://acme.okta.com/oauth2/authorize";
    }, 5);
    setTimeout(() => {
      transport.currentUrl = "https://staging.example.com/app/home";
      transport.selectorMatched = true;
    }, 25);

    const result = await captureInteractiveLoginSession({
      transport,
      allowedOrigins: ["https://staging.example.com"],
      postLoginUrl: "https://staging.example.com/app",
      postLoginSelector: "#user-menu",
      pollIntervalMs: 10,
      timeoutMs: 2_000,
      now: () => nowIso,
    });

    assert.equal(transport.closed, true);
    assert.equal(result.cookieCount, 1);
    assert.equal(result.expiresAt, "2026-12-23T13:00:00Z");
  });

  test("fails closed when user confirms while still on IdP origin or when nothing is captured", async () => {
    const idpTransport = new InteractiveMockTransport();
    await assert.rejects(
      () =>
        captureInteractiveLoginSession({
          transport: idpTransport,
          allowedOrigins: ["https://staging.example.com"],
          waitForUserReady: async () => {
            idpTransport.currentUrl = "https://acme.okta.com/login";
          },
        }),
      /outside|allowlisted origin/i,
    );
    assert.equal(idpTransport.closed, true);

    const emptyTransport = new InteractiveMockTransport();
    await assert.rejects(
      () =>
        captureInteractiveLoginSession({
          transport: emptyTransport,
          allowedOrigins: ["https://staging.example.com"],
          waitForUserReady: async () => {
            emptyTransport.currentUrl = "https://staging.example.com/home";
          },
        }),
      /No origin-scoped cookies or web storage/i,
    );
    assert.equal(emptyTransport.closed, true);

    // Pre-launch validation error must still close transport cleanly (no orphaned browser)
    const badStartTransport = new InteractiveMockTransport();
    await assert.rejects(
      () =>
        captureInteractiveLoginSession({
          transport: badStartTransport,
          allowedOrigins: ["https://staging.example.com"],
          startUrl: "https://other.example.com/login",
          waitForUserReady: async () => {},
        }),
      /outside allowed origins/,
    );
    assert.equal(badStartTransport.closed, true, "validation failure must still close browser transport");

    // OAuth popup / second-tab reattachment captures storage from the new tab on the allowlisted origin
    const popupTransport = new InteractiveMockTransport();
    popupTransport.extraTargets = [
      { targetId: "popup-2", type: "page", url: "https://staging.example.com/callback" },
    ];
    popupTransport.extraTargetOrigin = "https://staging.example.com";
    popupTransport.extraTargetLocalStorage = { access_token: "popup-oauth-secret-token-987654" };
    const popupResult = await captureInteractiveLoginSession({
      transport: popupTransport,
      allowedOrigins: ["https://staging.example.com"],
      waitForUserReady: async () => {
        popupTransport.currentUrl = "https://acme.okta.com/done";
      },
      now: () => "2026-12-23T12:00:00Z",
    });
    assert.equal(popupTransport.closed, true);
    assert.equal(popupResult.storageOriginCount, 1);
    assert.equal(popupResult.storageKeyCount, 1);
    assert.equal(popupResult.finalOrigin, "https://staging.example.com");
  });

  test("enforces keyring expiry, rejects cross-origin storage, and keeps manual slots backwards-compatible", async () => {
    const store = new MemorySecretStore();
    const expSec = Math.floor(Date.parse("2026-12-23T14:00:00Z") / 1000);

    await assert.rejects(
      () =>
        saveAccessToKeyring(store, "bad-storage", {
          allowedOrigins: ["https://staging.example.com"],
          storage: [{ origin: "https://evil.example.com", localStorage: { token: "abc1234567" } }],
        }),
      /not in allowedOrigins/,
    );

    await saveAccessToKeyring(store, "sso-slot", {
      allowedOrigins: ["https://staging.example.com"],
      cookies: [
        {
          name: "sid",
          value: "secret-cookie-value-1234",
          url: "https://staging.example.com/",
          httpOnly: true,
          secure: true,
          expires: expSec,
        },
      ],
      storage: [
        {
          origin: "https://staging.example.com",
          localStorage: { access_token: "storage-secret-token-5678" },
        },
      ],
      session: {
        capturedAt: "2026-12-23T12:00:00Z",
        expiresAt: "2026-12-23T14:00:00Z",
        source: "interactive-login",
      },
    });

    const beforeExpiry = await inspectAccessInKeyring(store, "sso-slot", "https://staging.example.com", {
      now: () => "2026-12-23T13:00:00Z",
    });
    assert.equal(beforeExpiry?.expired, false);
    assert.equal(beforeExpiry?.expiresAt, "2026-12-23T14:00:00Z");
    assert.equal(beforeExpiry?.storageOriginCount, 1);
    assert.equal(beforeExpiry?.storageKeyCount, 1);

    const loadedLive = await loadAccessFromKeyring(store, "sso-slot", "https://staging.example.com", {
      now: () => "2026-12-23T13:00:00Z",
    });
    assert.equal(loadedLive?.cookies?.length, 1);
    assert.equal(loadedLive?.storage?.length, 1);

    // After expiry -> inspect marks expired, load throws SessionExpiredError with login hint
    const afterExpiry = await inspectAccessInKeyring(store, "sso-slot", "https://staging.example.com", {
      now: () => "2026-12-23T14:05:00Z",
    });
    assert.equal(afterExpiry?.expired, true);

    await assert.rejects(
      () =>
        loadAccessFromKeyring(store, "sso-slot", "https://staging.example.com", {
          now: () => "2026-12-23T14:05:00Z",
        }),
      (err: unknown) => {
        assert.ok(err instanceof SessionExpiredError);
        assert.match(err.hint ?? "", /fst creds login sso-slot --origin https:\/\/staging\.example\.com/);
        return true;
      },
    );

    // Explicit allowExpired: true allows inspection/recovery without throwing
    const allowedExpired = await loadAccessFromKeyring(store, "sso-slot", "https://staging.example.com", {
      now: () => "2026-12-23T14:05:00Z",
      allowExpired: true,
    });
    assert.equal(allowedExpired?.cookies?.length, 1);

    // Backwards compatibility: manual slot without session or cookie expires stays live
    await saveAccessToKeyring(store, "manual-legacy", {
      allowedOrigins: ["https://staging.example.com"],
      basicAuth: { username: "qa", password: "manual-password-123" },
      cookies: [
        {
          name: "expired_helper",
          value: "old-cookie-1234",
          url: "https://staging.example.com/",
          expires: Math.floor(Date.parse("2026-12-23T11:00:00Z") / 1000),
        },
      ],
    });
    const legacyCheck = await inspectAccessInKeyring(store, "manual-legacy", "https://staging.example.com", {
      now: () => "2026-12-23T12:00:00Z",
    });
    assert.equal(legacyCheck?.expired, false);
    assert.equal(legacyCheck?.expiresAt, null);
    const legacyLoaded = await loadAccessFromKeyring(store, "manual-legacy", "https://staging.example.com", {
      now: () => "2026-12-23T12:00:00Z",
    });
    assert.equal(legacyLoaded?.basicAuth?.username, "qa");
    assert.equal(legacyLoaded?.cookies, undefined, "expired cookie is stripped while basicAuth remains live");

    // Cookie-only manual slot with all expired cookies fails closed with SessionExpiredError
    await saveAccessToKeyring(store, "manual-cookies-expired", {
      allowedOrigins: ["https://staging.example.com"],
      cookies: [
        {
          name: "sid",
          value: "expired-manual-cookie-123",
          url: "https://staging.example.com/",
          expires: Math.floor(Date.parse("2026-12-23T11:00:00Z") / 1000),
        },
      ],
    });
    await assert.rejects(
      () =>
        loadAccessFromKeyring(store, "manual-cookies-expired", "https://staging.example.com", {
          now: () => "2026-12-23T12:00:00Z",
        }),
      SessionExpiredError,
    );

    // Corrupted / malformed session metadata fails closed (never silently fails open)
    await store.set(
      "slot:corrupt-session",
      JSON.stringify({
        allowedOrigins: ["https://staging.example.com"],
        cookies: [{ name: "sid", value: "abc1234567", url: "https://staging.example.com/" }],
        session: { capturedAt: "2026-12-23T12:00:00Z", expiresAt: "not-a-date", source: "interactive-login" },
      }),
    );
    await assert.rejects(
      () => loadAccessFromKeyring(store, "corrupt-session", "https://staging.example.com"),
      SecretStoreError,
    );
  });

  test("seeds origin-guarded isolated-world web storage once, restores host-only cookies with expires, redacts opaque tokens, and strips cross-origin cookies", async () => {
    const secretJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJxYSJ9.secretSig987654";
    const opaqueRefresh = "v1.Mr8a9_X2kLpQz7nB4cV6wY0tR";
    const expSec = Math.floor(Date.parse("2026-12-24T00:00:00Z") / 1000);
    const access = {
      cookies: [
        {
          name: "sid",
          value: "cookie-secret-9999",
          url: "https://staging.example.com/",
          httpOnly: true,
          secure: true,
          expires: expSec,
        },
      ],
      storage: [
        {
          origin: "https://staging.example.com",
          localStorage: {
            auth_token: secretJwt,
            app_state: JSON.stringify({ nested: { opaque: opaqueRefresh } }),
            theme: "dark",
          },
          sessionStorage: { session_key: "sess-secret-8888" },
        },
      ],
    };

    // Harness start rejects non-allowlisted storage origins fail-closed
    const badHarness = new CredentialBlindHarness({
      runId: "bad-storage-origin",
      transport: new HarnessFlowTransport(),
      allowedOrigins: ["https://staging.example.com"],
      access: {
        storage: [{ origin: "https://evil.example.com", localStorage: { k: "v12345678" } }],
      },
    });
    await assert.rejects(() => badHarness.start(), /non-allowlisted origin/);

    // AccessController still strips Cookie on cross-origin hops
    const controller = new AccessController(access, ["https://staging.example.com"]);
    const stripped = controller.headersFor("https://cdn.other.example/asset.js", {
      Cookie: "sid=cookie-secret-9999",
      Accept: "*/*",
    });
    assert.deepEqual(stripped, [{ name: "Accept", value: "*/*" }]);

    const transport = new HarnessFlowTransport();
    transport.snapshotText = `Signed in dark mode token=${secretJwt} opaque=${opaqueRefresh} session=sess-secret-8888`;
    transport.shownText = `Debug view: ${opaqueRefresh}`;

    const harness = new CredentialBlindHarness({
      runId: "storage-run-1",
      transport,
      allowedOrigins: ["https://staging.example.com"],
      access,
      expectedHeadSha: C2,
      now: () => "2026-12-23T12:10:00Z",
    });

    await harness.start();
    const setCookieCall = transport.calls.find((c) => c.method === "Network.setCookie");
    assert.ok(setCookieCall, "must restore session cookie via Network.setCookie");
    assert.equal(setCookieCall.params.domain, undefined, "restored cookie must be host-only (no wildcard domain)");
    assert.equal(setCookieCall.params.url, "https://staging.example.com/");
    assert.equal(setCookieCall.params.expires, expSec, "must pass cookie expiry to Chromium");

    const addScriptCall = transport.calls.find((c) => c.method === "Page.addScriptToEvaluateOnNewDocument");
    assert.ok(addScriptCall, "must register origin-guarded storage seed script");
    assert.equal(addScriptCall.params.worldName, "fieldstation-seed", "storage seed must run in isolated world");
    assert.match(String(addScriptCall.params.source), /window !== window\.top/);
    assert.match(String(addScriptCall.params.source), /location\.origin !== "https:\/\/staging\.example\.com"/);

    const nav = await harness.navigate("https://staging.example.com/dashboard");
    assert.equal(nav.finalOriginAllowed, true);
    const removeScriptCall = transport.calls.find(
      (c) => c.method === "Page.removeScriptToEvaluateOnNewDocument",
    );
    assert.deepEqual(removeScriptCall?.params, { identifier: "seed-1" });

    // Storage secrets (JWT + opaque nested refresh token) are redacted, while benign UI words ("dark") stay intact
    const snap = await harness.snapshot();
    assert.equal(snap.text.includes(secretJwt), false);
    assert.equal(snap.text.includes(opaqueRefresh), false);
    assert.equal(snap.text.includes("sess-secret-8888"), false);
    assert.equal(snap.text.includes("dark"), true);

    // Screenshot showing opaque nested storage secret is withheld from the agent
    const withheldShot = await harness.screenshot("leak");
    assert.equal(withheldShot.withheld, true);
    assert.equal(withheldShot.imageBase64, null);

    // Screenshot showing only benign UI text is NOT withheld
    transport.shownText = "Welcome to dark mode dashboard";
    const cleanShot = await harness.screenshot("clean");
    assert.equal(cleanShot.withheld, false);
    assert.ok(cleanShot.imageBase64);

    await harness.close();
  });

  test("detectSessionRejection and runDeterministicRetest fail closed as blocked-or-not-assessed on 401 or SSO redirect", async () => {
    assert.equal(
      detectSessionRejection({ url: "https://staging.example.com/app", status: 401, finalOriginAllowed: true }).rejected,
      true,
    );
    const ssoReject = detectSessionRejection({
      url: "https://acme.okta.com/oauth2/authorize?code=super-secret&state=xyz",
      status: 200,
      finalOriginAllowed: false,
    });
    assert.equal(ssoReject.rejected, true);
    assert.match(ssoReject.reason ?? "", /https:\/\/acme\.okta\.com/);
    assert.equal((ssoReject.reason ?? "").includes("super-secret"), false);

    const priorBundle = sealEvidenceBundle(
      {
        schema: EVIDENCE_BUNDLE_SCHEMA,
        exported_at: "2026-12-23T10:00:00Z",
        change: {
          host: "github.com",
          repo: "acme/shop",
          pr: 42,
          head_sha: C1,
          checked_sha: C1,
          build_state: "known",
          pr_head_served: true,
        },
        run: {
          id: "verify-prior",
          kind: "review",
          follows: null,
          started_at: "2026-12-23T09:55:00Z",
          ended_at: "2026-12-23T10:00:00Z",
          end: "completed",
          change_verified: false,
        },
        execution: {
          executor_kind: "claude-code",
          model: "claude-sonnet-4-6",
          confinement: "agent-settings",
          guarantees: {
            confined: false,
            fenced: true,
            captures_by_fieldstation: 1,
            passwords_hidden_count: 1,
            own_agent: false,
          },
          initiated_by: { actor_id: "act-123456789abc", github_login_hash: null, is_pr_author: null },
        },
        risk_and_scope: { depth: "standard", tier: "standard", matched_areas: [], skipped_reason: null },
        checks: [],
        limits: [],
        findings: [],
        human_post: null,
      },
      sha256,
      true,
    );
    const priorReplay = {
      schema: REPLAY_MANIFEST_SCHEMA,
      run_id: "verify-prior",
      redaction_enforced: true,
      frames: [
        {
          seq: 1,
          at: "2026-12-23T09:56:00Z",
          action: "navigate" as const,
          url: "https://staging.example.com/checkout",
          target: null,
          detail: "status=200",
          build_sha: C1,
          build_state: "known" as const,
          capture_sha256: null,
          withheld_reason: null,
        },
      ],
    };

    const ssoTransport = new HarnessFlowTransport();
    ssoTransport.redirectTo = "https://acme.okta.com/login/oauth?login_hint=alice@acme.com&token=leak12345";
    ssoTransport.navStatus = 200;

    const retest = await runDeterministicRetest({
      newRunId: "retest-sso-blocked",
      priorBundle,
      priorReplay,
      transport: ssoTransport,
      expectedHeadSha: C2,
      access: {
        cookies: [{ name: "sid", value: "stale-cookie-value-1234", url: "https://staging.example.com/" }],
      },
      credentialSlot: "staging-sso",
      actorId: "act-123456789abc",
      now: () => "2026-12-23T12:30:00Z",
    });

    assert.equal(retest.sessionRejected, true);
    assert.match(retest.sessionHint ?? "", /fst creds login staging-sso --origin https:\/\/staging\.example\.com/);
    assert.equal(retest.retestOutcome, "inconclusive");
    assert.equal(retest.bundle.run.end, "blocked");
    assert.equal(retest.bundle.run.change_verified, null);
    assert.equal(gradeEvidenceBundle(retest.bundle, C2).claim, "blocked-or-not-assessed");
    assert.equal(JSON.stringify(retest.bundle).includes("stale-cookie-value-1234"), false);
    assert.equal(JSON.stringify(retest.bundle).includes("leak12345"), false);
    assert.equal(JSON.stringify(retest.replay).includes("alice@acme.com"), false, "IdP login_hint email must never enter replay.json");
    assert.equal(JSON.stringify(retest.replay).includes("leak12345"), false);
    // Verify notes.json hashes match bundle.json hashes cleanly (no triage tamper rejection)
    const resolvedNotes = resolveRunNotes(retest.bundle, retest.notes);
    assert.equal(resolvedNotes.limits.get("lim-session-rejected")?.status, "verified");
  });

  test("v0.3 dogfood regressions: sourcePort/sourceScheme filtering, path-scoped WordPress cookies, and segment-boundary --post-login-url", async () => {
    const nowSec = Math.floor(Date.parse("2026-12-23T12:00:00Z") / 1000);
    const filtered = filterOriginScopedCookies(
      [
        {
          name: "idp_session",
          value: "idp-sibling-port-secret",
          domain: "127.0.0.1",
          path: "/",
          sourcePort: 18093,
          sourceScheme: "NonSecure",
          httpOnly: true,
        },
        {
          name: "wordpress_hash",
          value: "wp-admin-cookie-secret",
          domain: "127.0.0.1",
          path: "/wp-admin",
          sourcePort: 18088,
          sourceScheme: "NonSecure",
          httpOnly: true,
        },
        {
          name: "wordpress_logged_in_hash",
          value: "wp-root-cookie-secret",
          domain: "127.0.0.1",
          path: "/",
          sourcePort: 18088,
          sourceScheme: "NonSecure",
          httpOnly: true,
        },
        {
          name: "wrong_scheme",
          value: "https-only-cookie-secret",
          domain: "127.0.0.1",
          path: "/",
          sourcePort: 18088,
          sourceScheme: "Secure",
          secure: true,
        },
      ],
      ["http://127.0.0.1:18088"],
      nowSec,
    );
    assert.deepEqual(
      filtered.map((c) => `${c.name}@${new URL(c.url).pathname}`).sort(),
      ["wordpress_hash@/wp-admin", "wordpress_logged_in_hash@/"],
    );

    // Segment-boundary --post-login-url="/" must NOT false-match "/login"
    const t = new InteractiveMockTransport();
    t.cookies = [
      { name: "sid", value: "session-val-1234", domain: "127.0.0.1", path: "/", sourcePort: 18088, sourceScheme: "NonSecure" },
    ];
    await assert.rejects(
      () =>
        captureInteractiveLoginSession({
          transport: t,
          allowedOrigins: ["http://127.0.0.1:18088"],
          startUrl: "http://127.0.0.1:18088/login",
          postLoginUrl: "http://127.0.0.1:18088/",
          timeoutMs: 150,
          pollIntervalMs: 25,
        }),
      /Timed out/,
    );
    assert.equal(t.closed, true);
  });
});
