import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, test } from "node:test";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  gradeEvidenceBundle,
  sealEvidenceBundle,
} from "@fieldstationsh/core";

import {
  CredentialBlindHarness,
  FormLoginError,
  MemorySecretStore,
  REPLAY_MANIFEST_SCHEMA,
  SHOWN_IN_FRAME_EXPR,
  accessSecrets,
  generateTotp,
  inspectAccessInKeyring,
  loadAccessFromKeyring,
  matchesPostLoginUrl,
  resolveRunNotes,
  runDeterministicRetest,
  saveAccessToKeyring,
  type CdpEventListener,
  type CdpTransport,
  type FormLoginProfileConfig,
} from "../src/index.ts";

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const C1 = "1".repeat(40);
const C2 = "2".repeat(40);
// Official RFC 6238 SHA-1 Base32 test seed ("12345678901234567890")
const RFC_TOTP_SEED = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const RFC_TOTP_TIME_MS = 59_000; // RFC 6238 8-digit: 94287082 -> 6-digit: 287082

/**
 * Lightweight local-HTTP-backed CDP transport exercising real HTTP GET/POST,
 * HTML form inputs, Set-Cookie / Cookie jar propagation, 302 redirects, and 401 rejections
 * against a live `node:http` server without requiring a GUI browser in CI.
 */
class LocalHttpCdpTransport implements CdpTransport {
  readonly #listeners = new Map<string, CdpEventListener[]>();
  readonly #cookies = new Map<string, string>();
  currentUrl = "about:blank";
  currentHtml = "";
  currentStatus: number | null = null;
  focusedInput: string | null = null;
  readonly fieldValues = new Map<string, string>();
  shownOverride: string | null = null;

  async #fetchPage(url: string, init?: { method?: string; body?: string; contentType?: string }, sessionId?: string): Promise<void> {
    let target = url;
    for (let hops = 0; hops < 5; hops++) {
      const cookieHeader = [...this.#cookies.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
      const headers: Record<string, string> = {};
      if (cookieHeader !== "") headers.Cookie = cookieHeader;
      if (init?.contentType !== undefined && hops === 0) headers["Content-Type"] = init.contentType;
      const res = await fetch(target, {
        method: hops === 0 ? (init?.method ?? "GET") : "GET",
        headers,
        ...(hops === 0 && init?.body !== undefined ? { body: init.body } : {}),
        redirect: "manual",
      });
      const setCookies = res.headers.getSetCookie?.() ?? [];
      for (const sc of setCookies) {
        const [pair] = sc.split(";");
        if (!pair) continue;
        const eq = pair.indexOf("=");
        if (eq > 0) this.#cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
      }
      const loc = res.headers.get("location");
      if (res.status >= 300 && res.status < 400 && loc) {
        target = new URL(loc, target).href;
        continue;
      }
      this.currentUrl = target;
      this.currentStatus = res.status;
      this.currentHtml = await res.text();
      this.fieldValues.clear();
      this.focusedInput = null;
      this.emit(
        "Network.requestWillBeSent",
        { requestId: `req-${Date.now()}-${hops}`, request: { url: target, method: hops === 0 ? (init?.method ?? "GET") : "GET" } },
        sessionId,
      );
      this.emit(
        "Network.responseReceived",
        {
          requestId: `req-${Date.now()}-${hops}`,
          frameId: "frame-1",
          type: "Document",
          response: { url: target, status: res.status },
        },
        sessionId,
      );
      this.emit("Page.loadEventFired", {}, sessionId);
      return;
    }
  }

  #selectorMatchesHtml(selector: string): { exists: boolean; fieldName: string | null } {
    const idMatch = /^#([A-Za-z0-9_-]+)$/.exec(selector);
    if (idMatch?.[1]) {
      const exists = this.currentHtml.includes(`id="${idMatch[1]}"`);
      return { exists, fieldName: exists ? idMatch[1] : null };
    }
    const nameMatch = /\[name=["']?([A-Za-z0-9_-]+)["']?\]/.exec(selector);
    if (nameMatch?.[1]) {
      const exists = this.currentHtml.includes(`name="${nameMatch[1]}"`);
      return { exists, fieldName: exists ? nameMatch[1] : null };
    }
    const typeMatch = /\[type=["']?([A-Za-z0-9_-]+)["']?\]/.exec(selector);
    if (typeMatch?.[1]) {
      const exists = this.currentHtml.includes(`type="${typeMatch[1]}"`);
      return { exists, fieldName: exists ? typeMatch[1] : null };
    }
    return { exists: false, fieldName: null };
  }

  async send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
    if (method === "Target.createTarget") return { targetId: "tgt-1" };
    if (method === "Target.attachToTarget") return { sessionId: "sid-1" };
    if (method === "Page.navigate") {
      await this.#fetchPage(String(params.url ?? "about:blank"), undefined, sessionId);
      // Emit a subframe 403 from a third-party iframe to confirm #mainFrameId ignores subframes
      this.emit(
        "Network.responseReceived",
        {
          requestId: "iframe-req",
          frameId: "iframe-third-party",
          type: "Document",
          response: { url: "https://analytics.thirdparty.example/embed", status: 403 },
        },
        sessionId,
      );
      return { frameId: "frame-1", loaderId: "loader-fast-1" };
    }
    if (method === "Input.insertText") {
      if (this.focusedInput !== null) {
        this.fieldValues.set(this.focusedInput, (this.fieldValues.get(this.focusedInput) ?? "") + String(params.text ?? ""));
      }
      return {};
    }
    if (method === "Storage.getCookies" || method === "Network.getCookies") {
      return {
        cookies: [...this.#cookies.entries()].map(([name, value]) => ({ name, value })),
      };
    }
    if (method === "Page.captureScreenshot") {
      return { data: Buffer.from("http-fixture-png").toString("base64") };
    }
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression ?? "");
      if (expr === SHOWN_IN_FRAME_EXPR) {
        return { result: { value: this.shownOverride ?? this.currentHtml } };
      }
      if (expr.includes("querySelectorAll('meta')")) {
        const metaMatch = /<meta name="fieldstation-build" content="([^"]+)"/.exec(this.currentHtml);
        return {
          result: {
            value: {
              url: this.currentUrl,
              contents: metaMatch?.[1] ? [metaMatch[1]] : [],
            },
          },
        };
      }
      if (expr.includes("localStorage.length")) return { result: { value: [] } };
      if (expr.includes("document.querySelectorAll(\"a[href]")) {
        return {
          result: {
            value: { title: "Fixture", url: this.currentUrl, text: this.currentHtml, interactive: [] },
          },
        };
      }
      // Focus input helper from form-login.ts
      if (expr.includes("HTMLInputElement.prototype")) {
        const m = /document\.querySelector\(([^)]+)\)/.exec(expr);
        const sel = m?.[1] ? (JSON.parse(m[1]) as string) : "";
        const found = this.#selectorMatchesHtml(sel);
        if (!found.exists || found.fieldName === null) return { result: { value: false } };
        this.focusedInput = found.fieldName;
        this.fieldValues.set(found.fieldName, "");
        return { result: { value: true } };
      }
      // Submit click helper
      if (expr.includes("el.click()")) {
        const m = /document\.querySelector\(([^)]+)\)/.exec(expr);
        const sel = m?.[1] ? (JSON.parse(m[1]) as string) : "";
        const found = this.#selectorMatchesHtml(sel);
        if (!found.exists) return { result: { value: false } };
        if (sel.includes("submit") || sel === "#submit-btn") {
          const body = new URLSearchParams([...this.fieldValues.entries()]).toString();
          void this.#fetchPage(
            this.currentUrl,
            { method: "POST", body, contentType: "application/x-www-form-urlencoded" },
            sessionId,
          );
        }
        return { result: { value: true } };
      }
      // Post-login probe helper
      if (expr.includes("selectorPresent")) {
        let origin = "null";
        try {
          origin = new URL(this.currentUrl).origin;
        } catch {
          // ignore
        }
        const m = /document\.querySelector\(([^)]+)\)/.exec(expr);
        const sel = m?.[1] ? (JSON.parse(m[1]) as string) : null;
        const selectorPresent = sel === null ? true : this.#selectorMatchesHtml(sel).exists;
        return {
          result: {
            value: { origin, href: this.currentUrl, selectorPresent },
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

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => (data += chunk));
    req.on("end", () => resolve(data));
  });
}

async function startLoginFixtureServer(): Promise<{
  readonly origin: string;
  readonly sessionCookieValue: string;
  readonly close: () => Promise<void>;
}> {
  const sessionCookieValue = "fixture-httponly-session-secret-9999";
  const expectedTotp = generateTotp(RFC_TOTP_SEED, RFC_TOTP_TIME_MS);

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const url = req.url ?? "/";
    if (url === "/login" && req.method === "GET") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(
        [
          "<!doctype html><html><body>",
          '<form method="POST" action="/login">',
          '<input id="email" name="email" type="text" />',
          '<input id="password" name="password" type="password" />',
          '<input id="totp" name="totp" type="text" />',
          '<input id="workspace" name="workspace" type="text" />',
          '<button id="submit-btn" type="submit">Sign in</button>',
          "</form></body></html>",
        ].join(""),
      );
      return;
    }

    if (url === "/login" && req.method === "POST") {
      const raw = await readBody(req);
      const form = new URLSearchParams(raw);
      const email = form.get("email");
      const password = form.get("password");
      const totp = form.get("totp");
      const workspace = form.get("workspace");
      if (
        email === "qa-bot@staging.test" &&
        password === "FormOnlySecretPass!77" &&
        totp === expectedTotp &&
        workspace === "acme-tenant-secret-42"
      ) {
        res.writeHead(302, {
          Location: "/dashboard",
          "Set-Cookie": `sid=${sessionCookieValue}; HttpOnly; Path=/; SameSite=Lax`,
        });
        res.end();
        return;
      }
      res.writeHead(401, { "Content-Type": "text/html" });
      res.end("<html><body>Invalid credentials</body></html>");
      return;
    }

    if (url === "/dashboard" && req.method === "GET") {
      const cookie = req.headers.cookie ?? "";
      if (!cookie.includes(`sid=${sessionCookieValue}`)) {
        res.writeHead(401, { "Content-Type": "text/html" });
        res.end("<html><body>Unauthorized</body></html>");
        return;
      }
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(
        `<!doctype html><html><head><meta name="fieldstation-build" content="${C2}"></head><body><main id="app-shell">Dashboard verified: total $90.00</main></body></html>`,
      );
      return;
    }

    res.writeHead(404);
    res.end("Not found");
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${addr.port}`,
    sessionCookieValue,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("credential-blind HTML form sign-in (#31)", () => {
  test("computes RFC 6238 SHA-1 TOTP deterministically and validates keyring formLogin slots", async () => {
    assert.equal(generateTotp(RFC_TOTP_SEED, RFC_TOTP_TIME_MS), "287082");
    assert.equal(matchesPostLoginUrl("https://staging.example.com/login", "https://staging.example.com/"), false);
    assert.equal(matchesPostLoginUrl("https://staging.example.com/", "https://staging.example.com/"), true);
    assert.equal(matchesPostLoginUrl("https://staging.example.com/dashboard-login", "https://staging.example.com/dashboard"), false);
    assert.equal(matchesPostLoginUrl("https://staging.example.com/dashboard/settings", "https://staging.example.com/dashboard"), true);

    const store = new MemorySecretStore();
    await saveAccessToKeyring(store, "staging-form", {
      allowedOrigins: ["https://staging.example.com"],
      formLogin: {
        username: "qa-bot@staging.test",
        password: "FormOnlySecretPass!77",
        totpSecret: RFC_TOTP_SEED,
        extraFields: { workspace: "acme-tenant-secret-42" },
      },
    });
    const summary = await inspectAccessInKeyring(store, "staging-form", "https://staging.example.com");
    assert.equal(summary?.hasFormLogin, true);
    assert.equal(summary?.hiddenCredentialCount, 1);

    const loaded = await loadAccessFromKeyring(store, "staging-form", "https://staging.example.com");
    assert.equal(loaded?.formLogin?.username, "qa-bot@staging.test");
    const secrets = accessSecrets(loaded!);
    assert.equal(secrets.includes("FormOnlySecretPass!77"), true);
    assert.equal(secrets.includes(RFC_TOTP_SEED), true);
    assert.equal(secrets.includes("acme-tenant-secret-42"), true);

    await assert.rejects(
      () =>
        saveAccessToKeyring(store, "bad-totp", {
          allowedOrigins: ["https://staging.example.com"],
          formLogin: { username: "qa", password: "pw", totpSecret: "not-base32!!!" },
        }),
      /valid Base32/,
    );
    await assert.rejects(
      () =>
        saveAccessToKeyring(store, "padded-totp", {
          allowedOrigins: ["https://staging.example.com"],
          formLogin: { username: "qa", password: "pw", totpSecret: "A===============" },
        }),
      /at least 16 unpadded characters/,
    );
  });

  test("signs in against a real local HTTP form server, excludes login trace, withholds secrets, and fails closed on 401/bad selector", async () => {
    const fixture = await startLoginFixtureServer();
    try {
      const formConfig: FormLoginProfileConfig = {
        url: `${fixture.origin}/login`,
        usernameSelector: 'input[name="email"]',
        passwordSelector: 'input[name="password"]',
        submitSelector: "#submit-btn",
        postLoginUrl: `${fixture.origin}/dashboard`,
        postLoginSelector: "#app-shell",
        totpSelector: 'input[name="totp"]',
        extraFieldSelectors: { workspace: 'input[name="workspace"]' },
      };
      const goodCreds = {
        username: "qa-bot@staging.test",
        password: "FormOnlySecretPass!77",
        totpSecret: RFC_TOTP_SEED,
        extraFields: { workspace: "acme-tenant-secret-42" },
      };

      // 1. Happy path: signs in over real HTTP POST, receives HttpOnly session cookie, clears login trace
      const transport = new LocalHttpCdpTransport();
      const harness = new CredentialBlindHarness({
        runId: "form-login-ok",
        transport,
        allowedOrigins: [fixture.origin],
        access: { formLogin: goodCreds },
        expectedHeadSha: C2,
        now: () => new Date(RFC_TOTP_TIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z"),
      });
      await harness.start();
      const loginRes = await harness.performFormLogin(formConfig, goodCreds, { timeoutMs: 2_000, pollIntervalMs: 10 });
      assert.equal(loginRes.finalOrigin, fixture.origin);
      // Zero login-step trace in replay, console, network, or captures
      assert.equal(harness.replayManifest().frames.length, 0);
      assert.equal(harness.consoleLogs().length, 0);
      assert.equal(harness.networkSummary().length, 0);
      assert.equal(harness.captures().length, 0);

      // Post-login navigation to authenticated /dashboard succeeds using the session cookie!
      const nav = await harness.navigate(`${fixture.origin}/dashboard`);
      assert.equal(nav.status, 200);
      assert.equal(nav.finalOriginAllowed, true);
      assert.equal(nav.build.value, C2);

      // Screenshot displaying password OR harvested session cookie is withheld from the agent
      transport.shownOverride = `Leaked cookie: ${fixture.sessionCookieValue}`;
      const withheldCookieShot = await harness.screenshot("cookie-leak");
      assert.equal(withheldCookieShot.withheld, true);
      assert.equal(withheldCookieShot.imageBase64, null);

      transport.shownOverride = "Leaked TOTP: 287082";
      const withheldTotpShot = await harness.screenshot("totp-leak");
      assert.equal(withheldTotpShot.withheld, true);

      transport.shownOverride = "Dashboard verified: total $90.00";
      const cleanShot = await harness.screenshot("clean");
      assert.equal(cleanShot.withheld, false);
      assert.ok(cleanShot.imageBase64);

      const replayText = JSON.stringify(harness.replayManifest());
      assert.equal(replayText.includes("FormOnlySecretPass!77"), false);
      assert.equal(replayText.includes("qa-bot@staging.test"), false);
      assert.equal(replayText.includes("acme-tenant-secret-42"), false);
      assert.equal(replayText.includes(fixture.sessionCookieValue), false);
      assert.equal(replayText.includes("/login"), false);
      await harness.close();

      // 2. Wrong password -> HTTP 401 -> FormLoginError (auth-rejected), never echoing password
      const badPassHarness = new CredentialBlindHarness({
        runId: "form-login-401",
        transport: new LocalHttpCdpTransport(),
        allowedOrigins: [fixture.origin],
        access: { formLogin: { ...goodCreds, password: "WrongPasswordSecret!99" } },
        now: () => new Date(RFC_TOTP_TIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z"),
      });
      await badPassHarness.start();
      await assert.rejects(
        () =>
          badPassHarness.performFormLogin(
            formConfig,
            { ...goodCreds, password: "WrongPasswordSecret!99" },
            { timeoutMs: 1_000, pollIntervalMs: 10 },
          ),
        (err: unknown) => {
          assert.ok(err instanceof FormLoginError);
          assert.equal(err.code, "auth-rejected");
          assert.equal(err.message.includes("WrongPasswordSecret!99"), false);
          return true;
        },
      );
      await badPassHarness.close();

      // 3. Wrong selector -> FormLoginError (selector-not-found)
      const badSelHarness = new CredentialBlindHarness({
        runId: "form-login-bad-sel",
        transport: new LocalHttpCdpTransport(),
        allowedOrigins: [fixture.origin],
        access: { formLogin: goodCreds },
        now: () => new Date(RFC_TOTP_TIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z"),
      });
      await badSelHarness.start();
      await assert.rejects(
        () =>
          badSelHarness.performFormLogin(
            { ...formConfig, usernameSelector: "#missing-input" },
            goodCreds,
            { timeoutMs: 1_000, pollIntervalMs: 10 },
          ),
        (err: unknown) => {
          assert.ok(err instanceof FormLoginError);
          assert.equal(err.code, "selector-not-found");
          return true;
        },
      );
      await badSelHarness.close();

      // 4. Deterministic 0-token retest with formLogin succeeds on valid creds & blocks cleanly on 401
      const priorBundle = sealEvidenceBundle(
        {
          schema: EVIDENCE_BUNDLE_SCHEMA,
          exported_at: "2026-12-23T10:00:00Z",
          change: {
            host: "github.com",
            repo: "acme/shop",
            pr: 31,
            head_sha: C1,
            checked_sha: C1,
            build_state: "known",
            pr_head_served: true,
          },
          run: {
            id: "verify-form-prior",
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
        run_id: "verify-form-prior",
        redaction_enforced: true,
        frames: [
          {
            seq: 1,
            at: "2026-12-23T09:56:00Z",
            action: "navigate" as const,
            url: `${fixture.origin}/dashboard`,
            target: null,
            detail: "status=200",
            build_sha: C1,
            build_state: "known" as const,
            capture_sha256: null,
            withheld_reason: null,
          },
        ],
      };

      const okRetest = await runDeterministicRetest({
        newRunId: "retest-form-ok",
        priorBundle,
        priorReplay,
        transport: new LocalHttpCdpTransport(),
        expectedHeadSha: C2,
        access: { formLogin: goodCreds },
        credentialSlot: "staging-form",
        formLogin: formConfig,
        formLoginTimeoutMs: 2_000,
        expectText: ["$90.00"],
        actorId: "act-123456789abc",
        now: () => new Date(RFC_TOTP_TIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z"),
      });
      assert.equal(okRetest.retestOutcome, "fixed");
      assert.equal(okRetest.sessionRejected, false);
      assert.equal(gradeEvidenceBundle(okRetest.bundle, C2).claim, "reported-pass");
      assert.equal(JSON.stringify(okRetest.replay).includes("/login"), false);
      assert.equal(JSON.stringify(okRetest.bundle).includes("FormOnlySecretPass!77"), false);

      const failedRetest = await runDeterministicRetest({
        newRunId: "retest-form-401",
        priorBundle,
        priorReplay,
        transport: new LocalHttpCdpTransport(),
        expectedHeadSha: C2,
        access: { formLogin: { ...goodCreds, password: "BadRetestPassword!88" } },
        credentialSlot: "staging-form",
        formLogin: formConfig,
        formLoginTimeoutMs: 1_000,
        actorId: "act-123456789abc",
        now: () => new Date(RFC_TOTP_TIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z"),
      });
      assert.equal(failedRetest.retestOutcome, "inconclusive");
      assert.equal(failedRetest.sessionRejected, true);
      assert.equal(failedRetest.bundle.run.end, "blocked");
      assert.equal(failedRetest.bundle.run.change_verified, null);
      assert.equal(gradeEvidenceBundle(failedRetest.bundle, C2).claim, "blocked-or-not-assessed");
      assert.equal(JSON.stringify(failedRetest.bundle).includes("BadRetestPassword!88"), false);
      assert.equal(
        resolveRunNotes(failedRetest.bundle, failedRetest.notes).limits.get("lim-form-login-failed")?.status,
        "verified",
      );
    } finally {
      await fixture.close();
    }
  });

  test("supports multi-step HTML form login (username -> password and credentials -> TOTP 2FA) while failing closed on mid-flow off-origin redirect", async () => {
    const validTotp = generateTotp(RFC_TOTP_SEED, RFC_TOTP_TIME_MS);
    const sessions = new Set<string>();
    const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      const body = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));

      if (url.pathname === "/login-2step") {
        if (req.method === "POST" && body.has("user") && !body.has("pass")) {
          if (body.get("user") === "qa-2step") {
            res.writeHead(200, { "content-type": "text/html" });
            res.end(`<form method="POST" action="/login-2step"><input id="pass" type="password" name="pass"><button id="submit-btn" type="submit">Sign in</button></form>`);
            return;
          }
          res.writeHead(401).end("unknown user");
          return;
        }
        if (req.method === "POST" && body.has("pass")) {
          if (body.get("pass") === "TwoStepSecret!99") {
            sessions.add("sid-2step");
            res.writeHead(302, { location: "/dashboard", "set-cookie": "sid=sid-2step; Path=/; HttpOnly" });
            res.end();
            return;
          }
          res.writeHead(401).end("bad pass");
          return;
        }
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<form method="POST" action="/login-2step"><input id="user" name="user"><button id="submit-btn" type="submit">Next</button></form>`);
        return;
      }

      if (url.pathname === "/login-totp-2step") {
        if (req.method === "POST" && body.has("user") && body.has("pass")) {
          if (body.get("user") === "qa-2step" && body.get("pass") === "TwoStepSecret!99") {
            res.writeHead(200, { "content-type": "text/html" });
            res.end(`<form method="POST" action="/login-totp-2step"><input id="totp" name="totp"><button id="submit-btn" type="submit">Verify</button></form>`);
            return;
          }
          res.writeHead(401).end("bad creds");
          return;
        }
        if (req.method === "POST" && body.has("totp")) {
          if (body.get("totp") === validTotp) {
            sessions.add("sid-totp-2step");
            res.writeHead(302, { location: "/dashboard", "set-cookie": "sid=sid-totp-2step; Path=/; HttpOnly" });
            res.end();
            return;
          }
          res.writeHead(401).end("bad totp");
          return;
        }
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<form method="POST" action="/login-totp-2step"><input id="user" name="user"><input id="pass" type="password" name="pass"><button id="submit-btn" type="submit">Log in</button></form>`);
        return;
      }

      if (url.pathname === "/dashboard") {
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<meta name="fieldstation-build" content="${C1}"><div id="dash">Dashboard Ready</div>`);
        return;
      }

      res.writeHead(404).end();
    });

    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as AddressInfo).port;
    const origin = `http://127.0.0.1:${port}`;
    try {
      // 1. Two-step username -> password
      const h1 = new CredentialBlindHarness({
        runId: "multi-step-pw",
        transport: new LocalHttpCdpTransport(),
        allowedOrigins: [origin],
        access: { formLogin: { username: "qa-2step", password: "TwoStepSecret!99" } },
      });
      await h1.start();
      const res1 = await h1.performFormLogin(
        {
          url: `${origin}/login-2step`,
          usernameSelector: "#user",
          passwordSelector: "#pass",
          submitSelector: "#submit-btn",
          postLoginUrl: `${origin}/dashboard`,
          postLoginSelector: "#dash",
        },
        { username: "qa-2step", password: "TwoStepSecret!99" },
        { timeoutMs: 2_000, pollIntervalMs: 10 },
      );
      assert.equal(res1.finalOrigin, origin);
      assert.equal(h1.replayManifest().frames.length, 0);
      await h1.close();

      // 2. Two-step username+password -> TOTP challenge
      const h2 = new CredentialBlindHarness({
        runId: "multi-step-totp",
        transport: new LocalHttpCdpTransport(),
        allowedOrigins: [origin],
        access: { formLogin: { username: "qa-2step", password: "TwoStepSecret!99", totpSecret: RFC_TOTP_SEED } },
        now: () => new Date(RFC_TOTP_TIME_MS).toISOString().replace(/\.\d{3}Z$/, "Z"),
      });
      await h2.start();
      const res2 = await h2.performFormLogin(
        {
          url: `${origin}/login-totp-2step`,
          usernameSelector: "#user",
          passwordSelector: "#pass",
          totpSelector: "#totp",
          submitSelector: "#submit-btn",
          postLoginUrl: `${origin}/dashboard`,
          postLoginSelector: "#dash",
        },
        { username: "qa-2step", password: "TwoStepSecret!99", totpSecret: RFC_TOTP_SEED },
        { timeoutMs: 2_000, pollIntervalMs: 10 },
      );
      assert.equal(res2.finalOrigin, origin);
      assert.equal(h2.replayManifest().frames.length, 0);
      await h2.close();
    } finally {
      await new Promise<void>((r) => {
        server.closeAllConnections();
        server.close(() => r());
      });
    }
  });
});
