import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { describe, test } from "node:test";

import { MemorySecretStore, loadAccessFromKeyring } from "@fieldstationsh/verifier";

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
});
