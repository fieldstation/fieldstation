import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { describe, test } from "node:test";

import {
  MemorySecretStore,
  loadAccessFromKeyring,
  type CdpTransport,
  type RawCdpCookie,
} from "@fieldstationsh/verifier";

import { AGENT_CREDS_SCHEMA } from "../src/creds-command.ts";
import { runCli } from "../src/main.ts";

describe("fst creds CLI: OS keyring credential slots without argv secrets", () => {
  test("refuses secret flags, raw tokens, and URL credentials on argv", async () => {
    const cases: readonly (readonly string[])[] = [
      ["creds", "set", "staging", "--password", "SuperSecret123!"],
      ["creds", "set", "staging", "--cookie", "sid=secret"],
      ["creds", "set", "staging", "--origin", "https://qa:SuperSecret@staging.example.com"],
      ["creds", "check", "staging", "ghp_1234567890abcdef1234567890abcdef1234"],
    ];
    for (const argv of cases) {
      const res = await runCli(argv);
      assert.equal(res.code, 2, `expected exit 2 for ${argv.join(" ")}`);
      assert.match(res.stderr, /Refusing/i);
      assert.equal(res.stderr.includes("SuperSecret"), false, "must never echo secret back");
      assert.equal(res.stderr.includes("ghp_1234567890"), false, "must never echo token back");
    }
  });

  test("sets, checks (with origin binding), and deletes slots via stdin without leaking secrets", async () => {
    const store = new MemorySecretStore();
    const payload = JSON.stringify({
      basicAuth: { username: "qa-bot", password: "KeyringOnlyPassword!99" },
      headers: { "X-Preview-Bypass": "header-secret-value-888" },
      cookies: [
        {
          name: "session_id",
          value: "cookie-secret-value-777",
          url: "https://staging.example.com",
        },
      ],
    });

    // 1. Set via readable stdin stream
    const stdin = new PassThrough();
    stdin.end(payload);
    const setRes = await runCli(
      ["creds", "set", "staging-qa", "--origin", "https://staging.example.com/checkout"],
      { verifyRuntime: { secretStore: store, stdin } },
    );
    assert.equal(setRes.code, 0, setRes.stderr);
    assert.match(setRes.stdout, /Saved credential slot `staging-qa`/);
    assert.match(setRes.stdout, /https:\/\/staging\.example\.com/);
    assert.equal(setRes.stdout.includes("KeyringOnlyPassword!99"), false);
    assert.equal(setRes.stdout.includes("header-secret-value-888"), false);
    assert.equal(setRes.stdout.includes("cookie-secret-value-777"), false);

    // 2. Check (JSON tier) on allowed origin
    const checkOk = await runCli(
      ["creds", "check", "staging-qa", "--origin", "https://staging.example.com", "--json"],
      { verifyRuntime: { secretStore: store } },
    );
    assert.equal(checkOk.code, 0, checkOk.stderr);
    const parsed = JSON.parse(checkOk.stdout) as {
      schema: string;
      present: boolean;
      slot: string;
      allowedOrigins: string[];
      hasBasicAuth: boolean;
      headerNames: string[];
      cookieCount: number;
      hiddenCredentialCount: number;
    };
    assert.equal(parsed.schema, AGENT_CREDS_SCHEMA);
    assert.equal(parsed.present, true);
    assert.equal(parsed.slot, "staging-qa");
    assert.deepEqual(parsed.allowedOrigins, ["https://staging.example.com"]);
    assert.equal(parsed.hasBasicAuth, true);
    assert.deepEqual(parsed.headerNames, ["X-Preview-Bypass"]);
    assert.equal(parsed.cookieCount, 1);
    assert.equal(parsed.hiddenCredentialCount, 3);
    assert.equal(checkOk.stdout.includes("KeyringOnlyPassword!99"), false);

    // 3. Check on wrong origin fails closed
    const checkWrongOrigin = await runCli(
      ["creds", "check", "staging-qa", "--origin", "https://other.example.com"],
      { verifyRuntime: { secretStore: store } },
    );
    assert.equal(checkWrongOrigin.code, 1);
    assert.match(checkWrongOrigin.stderr, /bound to https:\/\/staging\.example\.com/);

    // 4. Interop: loadAccessFromKeyring loads exact credentials for fst verify
    const loaded = await loadAccessFromKeyring(store, "staging-qa", "https://staging.example.com");
    assert.equal(loaded?.basicAuth?.password, "KeyringOnlyPassword!99");
    assert.equal(loaded?.headers?.["X-Preview-Bypass"], "header-secret-value-888");

    // 5. Delete slot & confirm absent
    const delRes = await runCli(["creds", "delete", "staging-qa", "--json"], {
      verifyRuntime: { secretStore: store },
    });
    assert.equal(delRes.code, 0, delRes.stderr);
    const checkMissing = await runCli(["creds", "check", "staging-qa"], {
      verifyRuntime: { secretStore: store },
    });
    assert.equal(checkMissing.code, 1);
    assert.match(checkMissing.stderr, /was not found/);
  });

  test("rejects malformed JSON without echoing secrets and rejects cross-origin cookies", async () => {
    const store = new MemorySecretStore();
    const badJson = await runCli(["creds", "set", "staging-bad"], {
      verifyRuntime: { secretStore: store, stdinText: '{ "password": "LeakySecretValue!"' },
    });
    assert.equal(badJson.code, 2);
    assert.equal(badJson.stderr.includes("LeakySecretValue!"), false);

    const crossOriginCookie = await runCli(
      ["creds", "set", "staging-cookie", "--origin", "https://staging.example.com"],
      {
        verifyRuntime: {
          secretStore: store,
          stdinText: JSON.stringify({
            cookies: [{ name: "sid", value: "val-12345678", url: "https://other.example.com" }],
          }),
        },
      },
    );
    assert.equal(crossOriginCookie.code, 1);
    assert.match(crossOriginCookie.stderr, /not in allowedOrigins/);

    // Explicit empty allowedOrigins: [] must fail closed (never silently become unrestricted)
    const emptyOrigins = await runCli(["creds", "set", "staging-empty"], {
      verifyRuntime: {
        secretStore: store,
        stdinText: JSON.stringify({
          basicAuth: { username: "qa", password: "pw" },
          allowedOrigins: [],
        }),
      },
    });
    assert.equal(emptyOrigins.code, 1);
    assert.match(emptyOrigins.stderr, /allowedOrigins cannot be empty/);

    // Flag-value secret scan catches secrets passed as --tenant value
    const flagValueSecret = await runCli([
      "creds",
      "check",
      "staging-qa",
      "--tenant",
      "ghp_1234567890abcdef1234567890abcdef1234",
    ]);
    assert.equal(flagValueSecret.code, 2);
    assert.match(flagValueSecret.stderr, /Refusing/);
  });

  test("fst creds login captures origin-scoped session into OS keyring and checks expiry without printing secrets", async () => {
    const store = new MemorySecretStore();
    const nowIso = "2026-12-23T12:00:00Z";
    const nowSec = Math.floor(Date.parse(nowIso) / 1000);
    const cookieSecret = "super-secret-sso-cookie-value-9999";
    const storageSecret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzc28ifQ.storageSig12345";

    const makeLoginTransport = (): CdpTransport => {
      let currentUrl = "about:blank";
      const cookies: RawCdpCookie[] = [
        {
          name: "staging_sid",
          value: cookieSecret,
          domain: "staging.example.com",
          path: "/",
          httpOnly: true,
          secure: true,
          sameSite: "Lax",
          expires: nowSec + 3600,
        },
        {
          name: "okta_sid",
          value: "okta-idp-secret-excluded-7777",
          domain: "acme.okta.com",
          path: "/",
          expires: nowSec + 3600,
        },
      ];
      return {
        async send(method, params = {}) {
          if (method === "Target.getTargets") {
            return { targetInfos: [{ targetId: "p1", type: "page", url: currentUrl }] };
          }
          if (method === "Target.attachToTarget") return { sessionId: "sid-1" };
          if (method === "Page.navigate") {
            currentUrl = String(params.url ?? "about:blank");
            return { frameId: "f1" };
          }
          if (method === "Network.getCookies") return { cookies };
          if (method === "Runtime.evaluate") {
            return {
              result: {
                value: {
                  origin: "https://staging.example.com",
                  href: "https://staging.example.com/dashboard",
                  localStorage: { access_token: storageSecret },
                  sessionStorage: {},
                },
              },
            };
          }
          return {};
        },
        on() {},
        async close() {},
      };
    };

    // 1. Missing --origin, mismatched --url origin, and overflowing --timeout fail closed before launching Chrome
    const missingOrigin = await runCli(["creds", "login", "staging-sso"]);
    assert.equal(missingOrigin.code, 2);
    assert.match(missingOrigin.stderr, /requires at least one --origin/);

    let launchedForBadUrl = false;
    const badStartUrl = await runCli(
      ["creds", "login", "staging-sso", "--origin", "https://staging.example.com", "--url", "https://other.example.com/login"],
      {
        verifyRuntime: {
          secretStore: store,
          createLoginTransport: async () => {
            launchedForBadUrl = true;
            return makeLoginTransport();
          },
        },
      },
    );
    assert.equal(badStartUrl.code, 2);
    assert.equal(launchedForBadUrl, false, "must reject mismatched --url origin before launching Chrome");
    assert.match(badStartUrl.stderr, /outside allowed origins/);

    const badTimeout = await runCli([
      "creds",
      "login",
      "staging-sso",
      "--origin",
      "https://staging.example.com",
      "--timeout",
      "25d",
    ]);
    assert.equal(badTimeout.code, 2);
    assert.match(badTimeout.stderr, /between 10s and 1h/);

    // 2. Non-TTY stdin without --post-login-url / --post-login-selector fails closed
    const nonTty = await runCli(["creds", "login", "staging-sso", "--origin", "https://staging.example.com"], {
      verifyRuntime: { secretStore: store, stdin: new PassThrough() },
    });
    assert.equal(nonTty.code, 2);
    assert.match(nonTty.stderr, /interactive TTY/i);

    // 2b. Real TTY stdin stream pressing Enter succeeds cleanly (regression for synchronous rl.close())
    const ttyStdin = new PassThrough() as PassThrough & { isTTY?: boolean };
    ttyStdin.isTTY = true;
    const promptedMessages: string[] = [];
    const ttyLoginPromise = runCli(
      ["creds", "login", "staging-tty", "--origin", "https://staging.example.com"],
      {
        verifyRuntime: {
          secretStore: store,
          stdin: ttyStdin,
          loginTransport: makeLoginTransport(),
          onPrompt: (msg: string) => {
            promptedMessages.push(msg);
            ttyStdin.write("\n");
          },
          now: () => nowIso,
        },
      },
    );
    const ttyRes = await ttyLoginPromise;
    assert.equal(ttyRes.code, 0, ttyRes.stderr);
    assert.equal(promptedMessages.length, 1);
    assert.match(ttyRes.stdout, /Saved interactive session for slot `staging-tty`/);
    assert.equal(ttyRes.stdout.includes(cookieSecret), false);

    // 3. Interactive login (--json) captures strictly origin-scoped state & never prints secret values
    const loginJson = await runCli(
      ["creds", "login", "staging-sso", "--origin", "https://staging.example.com", "--ttl", "30m", "--json"],
      {
        verifyRuntime: {
          secretStore: store,
          loginTransport: makeLoginTransport(),
          waitForUserReady: async () => {},
          now: () => nowIso,
        },
      },
    );
    assert.equal(loginJson.code, 0, loginJson.stderr);
    const parsedLogin = JSON.parse(loginJson.stdout) as {
      schema: string;
      action: string;
      saved: boolean;
      slot: string;
      allowedOrigins: string[];
      cookieCount: number;
      storageOriginCount: number;
      storageKeyCount: number;
      expiresAt: string | null;
      expired: boolean;
    };
    assert.equal(parsedLogin.schema, AGENT_CREDS_SCHEMA);
    assert.equal(parsedLogin.action, "login");
    assert.equal(parsedLogin.saved, true);
    assert.deepEqual(parsedLogin.allowedOrigins, ["https://staging.example.com"]);
    assert.equal(parsedLogin.cookieCount, 1);
    assert.equal(parsedLogin.storageOriginCount, 1);
    assert.equal(parsedLogin.storageKeyCount, 1);
    assert.equal(parsedLogin.expiresAt, "2026-12-23T12:30:00Z");
    assert.equal(parsedLogin.expired, false);
    assert.equal(loginJson.stdout.includes(cookieSecret), false);
    assert.equal(loginJson.stdout.includes(storageSecret), false);
    assert.equal(loginJson.stdout.includes("okta-idp-secret"), false);
    assert.equal(loginJson.stderr.includes(cookieSecret), false);

    // 4. `fst creds check` reports expiry and fails closed with hint once expired
    const checkExpired = await runCli(
      ["creds", "check", "staging-sso", "--origin", "https://staging.example.com"],
      {
        verifyRuntime: {
          secretStore: store,
          now: () => "2026-12-23T13:00:00Z",
        },
      },
    );
    assert.equal(checkExpired.code, 1);
    assert.match(checkExpired.stdout, /EXPIRED/);
    assert.match(checkExpired.stderr, /fst creds login staging-sso --origin https:\/\/staging\.example\.com/);
    assert.equal(checkExpired.stdout.includes(cookieSecret), false);

    // 5. `fst creds set` & `check` support `formLogin` credentials without echoing secrets
    const formSet = await runCli(
      ["creds", "set", "staging-form", "--origin", "https://staging.example.com", "--json"],
      {
        verifyRuntime: {
          secretStore: store,
          stdinText: JSON.stringify({
            formLogin: { username: "qa-bot@staging.test", password: "HiddenFormPassword!123" },
          }),
        },
      },
    );
    assert.equal(formSet.code, 0, formSet.stderr);
    const parsedFormSet = JSON.parse(formSet.stdout) as { hasFormLogin: boolean; hiddenCredentialCount: number };
    assert.equal(parsedFormSet.hasFormLogin, true);
    assert.equal(parsedFormSet.hiddenCredentialCount, 1);
    assert.equal(formSet.stdout.includes("HiddenFormPassword!123"), false);

    const formCheck = await runCli(["creds", "check", "staging-form", "--origin", "https://staging.example.com"], {
      verifyRuntime: { secretStore: store },
    });
    assert.equal(formCheck.code, 0, formCheck.stderr);
    assert.match(formCheck.stdout, /formLogin/);
    assert.equal(formCheck.stdout.includes("HiddenFormPassword!123"), false);
  });
});
