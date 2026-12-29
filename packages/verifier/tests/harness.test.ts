import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  AccessController,
  BuildTracker,
  CredentialBlindHarness,
  REDACTED,
  REPLAY_MANIFEST_SCHEMA,
  Redactor,
  SHOWN_IN_FRAME_EXPR,
  accessSecrets,
  assertAgentCdpMethodAllowed,
  credentialNamed,
  detectSessionRejection,
  evaluateBuildMeta,
  sessionSecrets,
  spellings,
  type CdpEventListener,
  type CdpTransport,
} from "../src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-harness-test-"));
after(() => rmSync(dir, { recursive: true, force: true }));

const SHA_A = "a".repeat(40);
const SHA_B = "b".repeat(40);

class MockCdpTransport implements CdpTransport {
  readonly calls: { method: string; params: Record<string, unknown>; sessionId?: string }[] = [];
  readonly #listeners = new Map<string, CdpEventListener[]>();
  pageUrl = "about:blank";
  navStatus = 200;
  metaContents: string[] = [SHA_A];
  shownText = "Welcome to Checkout";
  snapshotText = "Checkout total: $0.00";
  localStorageItems: { name: string; value: string }[] = [];
  cookies: { value: string }[] = [];
  pngBase64 = Buffer.from("fake-png-image-bytes").toString("base64");

  async send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
  ): Promise<Record<string, unknown>> {
    this.calls.push({ method, params, ...(sessionId !== undefined ? { sessionId } : {}) });
    if (method === "Target.createBrowserContext") return { browserContextId: "ctx-1" };
    if (method === "Target.createTarget") return { targetId: "tgt-1" };
    if (method === "Target.attachToTarget") return { sessionId: "sid-1" };
    if (method === "Page.navigate") {
      this.pageUrl = String(params.url ?? "about:blank");
      this.emit(
        "Network.requestWillBeSent",
        { requestId: "req-nav", request: { url: this.pageUrl, method: "GET" } },
        sessionId,
      );
      this.emit(
        "Network.responseReceived",
        {
          requestId: "req-nav",
          type: "Document",
          response: { url: this.pageUrl, status: this.navStatus },
        },
        sessionId,
      );
      return { frameId: "frame-1" };
    }
    if (method === "Network.getCookies" || method === "Storage.getCookies") {
      return { cookies: this.cookies };
    }
    if (method === "Page.captureScreenshot") {
      return { data: this.pngBase64 };
    }
    if (method === "Runtime.evaluate") {
      const expr = String(params.expression ?? "");
      if (expr === SHOWN_IN_FRAME_EXPR) {
        return { result: { value: this.shownText } };
      }
      if (expr.includes("querySelectorAll('meta')")) {
        return { result: { value: { url: this.pageUrl, contents: this.metaContents } } };
      }
      if (expr.includes("localStorage") && expr.includes("sessionStorage")) {
        return { result: { value: this.localStorageItems } };
      }
      if (expr.includes("document.querySelectorAll(\"a[href]")) {
        return {
          result: {
            value: {
              title: "Checkout",
              url: this.pageUrl,
              text: this.snapshotText,
              interactive: [
                {
                  index: 0,
                  tag: "button",
                  type: "submit",
                  role: null,
                  id: "pay-btn",
                  name: null,
                  label: "Pay now",
                  value: null,
                },
              ],
            },
          },
        };
      }
      if (expr.includes(".click()") || expr.includes(".focus()")) {
        return { result: { value: true } };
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
    const exact = `${sessionId ?? ""}:${method}`;
    for (const fn of this.#listeners.get(exact) ?? []) fn(params, sessionId);
    for (const fn of this.#listeners.get(`*:${method}`) ?? []) fn(params, sessionId);
  }

  async close(): Promise<void> {}
}

describe("secrets & redaction (secrets.ts)", () => {
  test("detects credential-named keys, walks nested JSON, and redacts raw/URL/form spellings", () => {
    assert.equal(credentialNamed("accessToken"), true);
    assert.equal(credentialNamed("api_key"), true);
    assert.equal(credentialNamed("session_id"), true);
    assert.equal(credentialNamed("themeMode"), false);

    const harvested = sessionSecrets({
      cookies: [{ value: "short" }, { value: "sess_cookie_9876543210" }],
      origins: [
        {
          localStorage: [
            {
              name: "auth_state",
              value: JSON.stringify({
                accessToken: "tok_secret_value_abc123",
                credentialType: "AccessToken",
              }),
            },
            {
              name: "plain_cache",
              value: "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123456",
            },
          ],
        },
      ],
    });
    assert.equal(harvested.has("short"), false);
    assert.equal(harvested.has("sess_cookie_9876543210"), true);
    assert.equal(harvested.has("tok_secret_value_abc123"), true);
    assert.equal(harvested.has("AccessToken"), false);

    assert.ok(spellings("pass word!").includes("pass+word%21"));

    const redactor = new Redactor(["my pass!", ...harvested]);
    assert.equal(redactor.holds("leaked my+pass%21 here"), true);
    assert.equal(redactor.redact("pw=my+pass%21"), `pw=${REDACTED}`);
    assert.equal(
      redactor.redactUrl("https://user:secret@staging.example.com/cb?token=abc123&page=2"),
      `https://staging.example.com/cb?token=%5BREDACTED%5D&page=2`,
    );
    const bytes = redactor.redactBytes(Buffer.from("header sess_cookie_9876543210 end"));
    assert.equal(bytes.toString("utf8"), `header ${REDACTED} end`);
  });
});

describe("per-origin Fetch access & OOPIF/cookie isolation (access.ts)", () => {
  test("injects auth/headers strictly on allowed origins and strips cookies on cross-origin hops", async () => {
    const access = new AccessController(
      {
        basicAuth: { username: "qa", password: "pw!" },
        headers: { "X-Bypass": "bypass-secret-123" },
        cookies: [{ name: "sid", value: "cookie-secret-9999", url: "https://staging.example.com" }],
      },
      ["https://staging.example.com"],
    );
    assert.equal(access.hiddenCredentialCount, 3);
    assert.ok(accessSecrets({ basicAuth: { username: "qa", password: "pw!" }, headers: { "X-Bypass": "bypass-secret-123" } }).includes("pw!"));

    // Allowed origin receives Basic auth (unless page already set Authorization) + custom header
    const allowed = access.headersFor("https://staging.example.com/checkout", {
      Accept: "text/html",
      "x-bypass": "spoofed",
    });
    assert.ok(allowed !== null);
    assert.equal(allowed.find((h) => h.name === "Authorization")?.value.startsWith("Basic "), true);
    assert.equal(allowed.filter((h) => h.name.toLowerCase() === "x-bypass").length, 1);
    assert.equal(allowed.find((h) => h.name === "X-Bypass")?.value, "bypass-secret-123");

    // Existing page Authorization header is preserved
    const withBearer = access.headersFor("https://staging.example.com/api", {
      Authorization: "Bearer app-token",
    });
    assert.equal(withBearer?.find((h) => h.name === "Authorization")?.value, "Bearer app-token");

    // Cross-origin redirect / third-party origin receives ZERO injected headers AND Cookie is stripped
    const crossOriginWithCookie = access.headersFor("https://thirdparty.example.net/track", {
      Accept: "*/*",
      Cookie: "sid=cookie-secret-9999",
    });
    assert.deepEqual(crossOriginWithCookie, [{ name: "Accept", value: "*/*" }]);

    // Same-host different-port origin also strips Cookie (closing RFC 6265 port-sharing leak)
    const diffPort = access.headersFor("https://staging.example.com:8443/other", {
      Cookie: "sid=cookie-secret-9999",
    });
    assert.deepEqual(diffPort, []);

    // CDP auto-attach wires Fetch on OOPIF child sessions before resuming
    const transport = new MockCdpTransport();
    await access.attachToCdp(transport, "sid-1");
    transport.emit("Target.attachedToTarget", { sessionId: "child-oopif-1" });
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(transport.calls.some((c) => c.method === "Fetch.enable" && c.sessionId === "child-oopif-1"));
    assert.ok(
      transport.calls.some(
        (c) => c.method === "Runtime.runIfWaitingForDebugger" && c.sessionId === "child-oopif-1",
      ),
    );

    // Fetch.requestPaused on cross-origin continues without injected auth
    transport.emit(
      "Fetch.requestPaused",
      {
        requestId: "req-302",
        request: { url: "https://other.example.org/landing", headers: { Cookie: "sid=cookie-secret-9999" } },
      },
      "sid-1",
    );
    await new Promise((r) => setTimeout(r, 10));
    const cont = transport.calls.find(
      (c) => c.method === "Fetch.continueRequest" && c.params.requestId === "req-302",
    );
    // Explicitly passes empty Cookie header so real Chromium overrides its cookie jar
    assert.deepEqual(cont?.params.headers, [{ name: "Cookie", value: "" }]);
  });
});

describe("build meta-tag tracking (build.ts)", () => {
  test("enforces single non-blank tag on 2xx allowed origin and detects mid-run deploy changes", () => {
    assert.equal(
      evaluateBuildMeta({
        url: "https://evil.example.com/",
        status: 200,
        metaContents: [SHA_A],
        metaTagName: "fieldstation-build",
        allowedOrigins: ["https://staging.example.com"],
      }).value,
      null,
    );
    assert.equal(
      evaluateBuildMeta({
        url: "https://staging.example.com/",
        status: 200,
        metaContents: [SHA_A, SHA_B],
        metaTagName: "fieldstation-build",
        allowedOrigins: ["https://staging.example.com"],
      }).value,
      null,
    );

    const tracker = new BuildTracker({
      expectedHeadSha: SHA_A,
      allowedOrigins: ["https://staging.example.com"],
    });
    assert.equal(tracker.summary().build_state, "unverified");

    tracker.record({ url: "https://staging.example.com/", status: 200, metaContents: [SHA_A] });
    assert.equal(tracker.summary().build_state, "known");
    assert.equal(tracker.summary().checked_sha, SHA_A);
    assert.equal(tracker.summary().pr_head_served, true);

    // Mid-run deploy to SHA_B flips build_state to "changed" and pr_head_served to false
    tracker.record({ url: "https://staging.example.com/cart", status: 200, metaContents: [SHA_B] });
    assert.equal(tracker.summary().build_state, "changed");
    assert.equal(tracker.summary().pr_head_served, false);
  });
});

describe("CredentialBlindHarness end-to-end invariants", () => {
  test("enforces origin allowlist, redaction, screenshot withholding, capture hashing, and replay manifest", async () => {
    const transport = new MockCdpTransport();
    const capturesDir = join(dir, "captures");
    const harness = new CredentialBlindHarness({
      runId: "run-harness-1",
      transport,
      allowedOrigins: ["https://staging.example.com"],
      access: {
        basicAuth: { username: "qa", password: "SuperSecretPassword!" },
        headers: { "X-Preview-Key": "preview-key-999999" },
        cookies: [
          {
            name: "session_id",
            value: "sess_live_token_1234567890",
            url: "https://staging.example.com",
          },
        ],
      },
      expectedHeadSha: SHA_A,
      capturesDir,
      now: () => "2026-12-18T10:00:00Z",
    });

    await harness.start();

    // Blocked agent CDP methods are explicitly refused by fence helper
    assert.throws(() => assertAgentCdpMethodAllowed("Network.getCookies"), /blocked/);
    assert.throws(() => assertAgentCdpMethodAllowed("Storage.getCookies"), /blocked/);

    // Non-http or out-of-origin navigation is blocked
    await assert.rejects(() => harness.navigate("file:///etc/passwd"), /disallowed protocol/);
    await assert.rejects(() => harness.navigate("https://evil.example.com/"), /outside allowed origins/);

    // Navigate on allowed origin
    const nav = await harness.navigate("https://staging.example.com/checkout?token=inline_url_secret");
    assert.equal(nav.build.value, SHA_A);
    assert.equal(nav.url.includes("inline_url_secret"), false);
    assert.equal(harness.buildSummary().pr_head_served, true);

    // Console log containing secret is redacted
    transport.emit(
      "Runtime.consoleAPICalled",
      {
        type: "log",
        args: [{ value: "debug session=sess_live_token_1234567890 pw=SuperSecretPassword!" }],
      },
      "sid-1",
    );
    assert.equal(harness.consoleLogs()[0]!.text, `debug session=${REDACTED} pw=${REDACTED}`);

    // Rotated localStorage token is harvested internally and redacted from snapshot
    transport.localStorageItems = [{ name: "authToken", value: "rotated_jwt_secret_987654321" }];
    transport.snapshotText = "Logged in with rotated_jwt_secret_987654321 and preview-key-999999";
    const snap = await harness.snapshot();
    assert.equal(snap.text.includes("rotated_jwt_secret_987654321"), false);
    assert.equal(snap.text.includes("preview-key-999999"), false);
    assert.equal(snap.text, `Logged in with ${REDACTED} and ${REDACTED}`);

    // Clean screenshot is returned to agent AND persisted locally
    transport.shownText = "Checkout total $0.00";
    const cleanShot = await harness.screenshot("checkout-clean");
    assert.equal(cleanShot.withheld, false);
    assert.ok(cleanShot.imageBase64 !== null);
    assert.equal(harness.captures().length, 1);
    const savedPath = harness.captures()[0]!.filePath!;
    assert.equal(existsSync(savedPath), true);
    assert.equal(readFileSync(savedPath).toString("utf8"), "fake-png-image-bytes");

    // Screenshot displaying a session secret in page/shadow DOM is WITHHELD from agent but kept locally
    transport.shownText = "Debug banner: rotated_jwt_secret_987654321";
    const withheldShot = await harness.screenshot("checkout-secret");
    assert.equal(withheldShot.withheld, true);
    assert.equal(withheldShot.imageBase64, null);
    assert.match(withheldShot.withheldReason ?? "", /session or credential secret/);
    assert.equal(harness.captures().length, 2);
    assert.equal(harness.captures()[1]!.withheldReason, withheldShot.withheldReason);

    // Interactions & replay manifest carry redacted values and capture hashes
    await harness.click("#pay-btn");
    await harness.type("#coupon", "SAVE20");
    await harness.press("Enter");

    const replay = harness.replayManifest();
    assert.equal(replay.schema, REPLAY_MANIFEST_SCHEMA);
    assert.equal(replay.redaction_enforced, true);
    assert.equal(replay.frames.length, 7);
    assert.equal(JSON.stringify(replay).includes("SuperSecretPassword!"), false);
    assert.equal(JSON.stringify(replay).includes("rotated_jwt_secret_987654321"), false);
    assert.equal(JSON.stringify(replay).includes("inline_url_secret"), false);

    await harness.close();
  });

  test("baseline patterns redact cleanly at offset > 0, holds() detects baseline secrets, and redactUrl scrubs repeated params + hash fragments", () => {
    const redactor = new Redactor();
    const ghToken = "ghp_1234567890abcdef1234567890abcdef1234";
    const redacted = redactor.redact(`prefix text before token=${ghToken} suffix`);
    assert.equal(redacted, `prefix text before token=${REDACTED} suffix`);
    assert.equal(redacted.includes("19"), false, "numeric regex offset must never leak into redacted output");
    assert.equal(redactor.holds(`found ${ghToken}`), true);
    assert.equal(redactor.holds("https://alice:s3cr3t@app.example.com/home"), true);

    const cleanUrl = redactor.redactUrl(
      "https://user:pw@staging.example.com/cb?token=first&page=2&token=second#access_token=fragsecret&tab=billing",
    );
    assert.equal(cleanUrl.includes("first"), false);
    assert.equal(cleanUrl.includes("second"), false);
    assert.equal(cleanUrl.includes("fragsecret"), false);
    assert.equal(cleanUrl.includes("user:pw"), false);
    assert.equal(cleanUrl, "https://staging.example.com/cb?token=%5BREDACTED%5D&page=2&token=%5BREDACTED%5D#access_token=%5BREDACTED%5D&tab=billing");
  });

  test("AccessController strips custom headers + Authorization on cross-origin hops and orders OOPIF Fetch.enable before resume", async () => {
    const access = new AccessController(
      {
        basicAuth: { username: "qa", password: "pw!" },
        headers: { "X-Preview-Secret": "Bearer tok_nested_secret_value_12345" },
      },
      ["https://staging.example.com"],
    );
    // Token pieces extracted from header values are captured by accessSecrets
    const secrets = accessSecrets({ headers: { "X-Preview-Secret": "Bearer tok_nested_secret_value_12345" } });
    assert.equal(secrets.includes("tok_nested_secret_value_12345"), true);

    const crossOrigin = access.headersFor("https://cdn.other.example/img.png", {
      "X-Preview-Secret": "Bearer tok_nested_secret_value_12345",
      Authorization: "Basic cWE6cHch",
      Cookie: "sid=secret",
      Accept: "image/png",
    });
    assert.ok(crossOrigin !== null);
    const byName = Object.fromEntries(crossOrigin.map((h) => [h.name, h.value]));
    assert.equal(byName["X-Preview-Secret"], undefined);
    assert.equal(byName.Authorization, undefined);
    assert.equal(byName.Cookie, undefined);
    assert.equal(byName.Accept, "image/png");

    // OOPIF Target.attachedToTarget enables Fetch before Runtime.runIfWaitingForDebugger
    const transport = new MockCdpTransport();
    await access.attachToCdp(transport, "sid-1");
    transport.calls.length = 0;
    transport.emit("Target.attachedToTarget", { sessionId: "child-sid-1" }, "sid-1");
    await new Promise((r) => setTimeout(r, 15));
    const childMethods = transport.calls.filter((c) => c.sessionId === "child-sid-1").map((c) => c.method);
    const fetchIdx = childMethods.indexOf("Fetch.enable");
    const resumeIdx = childMethods.indexOf("Runtime.runIfWaitingForDebugger");
    assert.ok(fetchIdx >= 0, "Fetch.enable must run on OOPIF child");
    assert.ok(resumeIdx > fetchIdx, "Runtime.runIfWaitingForDebugger must run strictly after Fetch.enable");
  });

  test("enforces selector fence, fail-closed screenshot withholding, password masking, origin drift block, and late re-redaction", async () => {
    const transport = new MockCdpTransport();
    const harness = new CredentialBlindHarness({
      runId: "run-hardening",
      transport,
      allowedOrigins: ["https://staging.example.com"],
      expectedHeadSha: SHA_A,
      now: () => "2026-12-18T10:00:00Z",
    });
    await harness.start();
    await harness.navigate("https://staging.example.com/login");

    // 1. Attribute selectors in click()/type() are refused (prevents CSS secret oracle)
    await assert.rejects(() => harness.click('input[value^="s"]'), /Attribute selectors/);
    await assert.rejects(() => harness.type('input[name="pw"]', "x"), /Attribute selectors/);

    // 2. Subframe Document response does not overwrite mainFrame URL or status
    transport.emit(
      "Network.responseReceived",
      {
        requestId: "req-subframe",
        frameId: "subframe-99",
        type: "Document",
        response: { url: "https://evil.example.com/embed", status: 500 },
      },
      "sid-1",
    );
    const snapStillAllowed = await harness.snapshot();
    assert.equal(snapStillAllowed.url, "https://staging.example.com/login");

    // 3. Fail-closed screenshot withholding when SHOWN_IN_FRAME_EXPR throws
    const origSend = transport.send.bind(transport);
    transport.send = async (method, params, sessionId) => {
      if (method === "Runtime.evaluate" && params?.expression === SHOWN_IN_FRAME_EXPR) {
        return { exceptionDetails: { text: "Execution context destroyed" } };
      }
      return origSend(method, params, sessionId);
    };
    const failClosedShot = await harness.screenshot("error-case");
    assert.equal(failClosedShot.withheld, true);
    assert.equal(failClosedShot.imageBase64, null);
    assert.match(failClosedShot.withheldReason ?? "", /unable to inspect/);
    transport.send = origSend;

    // 4. Late secret rotation re-redacts already-recorded console logs and replay frames on read
    transport.emit(
      "Runtime.consoleAPICalled",
      { type: "log", args: [{ value: "early log before harvest: late_secret_token_999888" }] },
      "sid-1",
    );
    transport.localStorageItems = [{ name: "sessionToken", value: "late_secret_token_999888" }];
    await harness.snapshot();
    assert.equal(harness.consoleLogs()[0]!.text.includes("late_secret_token_999888"), false);
    assert.equal(JSON.stringify(harness.replayManifest()).includes("late_secret_token_999888"), false);

    // 5. Origin drift outside allowedOrigins blocks further DOM reads AND screenshots
    transport.pageUrl = "https://external.example.com/oauth";
    await assert.rejects(() => harness.screenshot("off-origin"), /outside allowed origins/);
    await assert.rejects(() => harness.snapshot(), /outside allowed origins/);

    await harness.close();
  });

  test("refuses injecting cookies for non-allowlisted origins", async () => {
    const transport = new MockCdpTransport();
    const harness = new CredentialBlindHarness({
      runId: "run-bad-cookie",
      transport,
      allowedOrigins: ["https://staging.example.com"],
      access: {
        cookies: [{ name: "sid", value: "secret-12345678", url: "https://other.example.com" }],
      },
    });
    await assert.rejects(() => harness.start(), /non-allowlisted origin/);
  });

  test("v0.3 dogfood regressions: explicit Cookie override on sibling port, explicit cookie path, browser-target Storage.getCookies, same-origin login wall detection, and nested secret precision", async () => {
    // 1. AccessController.#handlePaused sends explicit empty Cookie header on same-host different-port requests
    //    so real Chromium does not re-attach cookies from the cookie jar.
    const access = new AccessController(
      { cookies: [{ name: "sid", value: "secret-sid-12345", url: "http://127.0.0.1:8088/" }] },
      ["http://127.0.0.1:8088"],
    );
    const fetchTransport = new MockCdpTransport();
    await access.attachToCdp(fetchTransport, "sid-1");
    fetchTransport.calls.length = 0;

    // Sibling port WITHOUT Cookie in request.headers still receives explicit empty Cookie override
    fetchTransport.emit(
      "Fetch.requestPaused",
      {
        requestId: "req-sibling-port",
        request: { url: "http://127.0.0.1:8089/probe", headers: { Accept: "*/*" } },
      },
      "sid-1",
    );
    // Unrelated third-party host without Cookie passes through untouched
    fetchTransport.emit(
      "Fetch.requestPaused",
      {
        requestId: "req-other-host",
        request: { url: "https://cdn.example.net/logo.png", headers: { Accept: "image/png" } },
      },
      "sid-1",
    );
    await new Promise((r) => setTimeout(r, 15));

    const siblingCont = fetchTransport.calls.find(
      (c) => c.method === "Fetch.continueRequest" && c.params.requestId === "req-sibling-port",
    );
    assert.ok(siblingCont !== undefined);
    const siblingHeaders = siblingCont.params.headers as { name: string; value: string }[];
    assert.deepEqual(
      siblingHeaders.find((h) => h.name === "Cookie"),
      { name: "Cookie", value: "" },
    );
    const otherCont = fetchTransport.calls.find(
      (c) => c.method === "Fetch.continueRequest" && c.params.requestId === "req-other-host",
    );
    assert.equal(otherCont?.params.headers, undefined);

    // 2. Network.setCookie preserves exact cookie path (e.g. /wp-admin) & Storage.getCookies uses browser target (no sessionId)
    const wpTransport = new MockCdpTransport();
    const wpHarness = new CredentialBlindHarness({
      runId: "run-wp-cookie-path",
      transport: wpTransport,
      allowedOrigins: ["http://127.0.0.1:18088"],
      access: {
        cookies: [
          { name: "wordpress_admin", value: "wp-admin-secret-value-1", url: "http://127.0.0.1:18088/wp-admin" },
        ],
      },
    });
    await wpHarness.start();
    const setCookieCall = wpTransport.calls.find((c) => c.method === "Network.setCookie");
    assert.equal(setCookieCall?.params.path, "/wp-admin");

    // Same-origin redirect from /wp-admin/ -> /wp-login.php (HTTP 200) triggers redirectedToLoginWall
    const origSend = wpTransport.send.bind(wpTransport);
    wpTransport.send = async (method, params, sessionId) => {
      if (method === "Page.navigate") {
        wpTransport.pageUrl = "http://127.0.0.1:18088/wp-login.php?redirect_to=%2Fwp-admin%2F";
        wpTransport.emit(
          "Network.responseReceived",
          {
            requestId: "req-wp-redirect",
            frameId: "frame-1",
            type: "Document",
            response: { url: wpTransport.pageUrl, status: 200 },
          },
          sessionId,
        );
        wpTransport.emit("Page.loadEventFired", {}, sessionId);
        return { frameId: "frame-1" };
      }
      return origSend(method, params, sessionId);
    };
    const redirectedNav = await wpHarness.navigate("http://127.0.0.1:18088/wp-admin/");
    assert.equal(redirectedNav.redirectedToLoginWall, true);
    const rejection = detectSessionRejection(redirectedNav);
    assert.equal(rejection.rejected, true);
    assert.match(rejection.reason ?? "", /wp-login\.php/);

    // Verify Storage.getCookies was invoked at Browser level (sessionId === undefined)
    const storageGetCookies = wpTransport.calls.find((c) => c.method === "Storage.getCookies");
    assert.ok(storageGetCookies !== undefined);
    assert.equal(storageGetCookies.sessionId, undefined);
    await wpHarness.close();

    // 3. Nested non-credential metadata inside a credential-named JSON object is not over-redacted,
    //    while direct credentials & nested credential-named keys are harvested.
    const secrets = sessionSecrets({
      cookies: [],
      origins: [
        {
          localStorage: [
            {
              name: "auth_session",
              value: JSON.stringify({
                accessToken: "tok_nested_secret_123456",
                profile: { displayName: "sam-shopper", theme: "dark-mode-v2" },
              }),
            },
          ],
        },
      ],
    });
    assert.equal(secrets.has("tok_nested_secret_123456"), true);
    assert.equal(secrets.has("sam-shopper"), false);
    assert.equal(secrets.has("dark-mode-v2"), false);
  });
});
