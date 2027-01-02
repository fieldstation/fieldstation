import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import {
  MAX_KEYRING_PAYLOAD_BYTES,
  SECRET_HELPER_ENV_VAR,
  SecretStoreError,
  WindowsDpapiSecretStore,
  createSecretStore,
  findChromiumExecutable,
  loadAccessFromKeyring,
  saveAccessToKeyring,
  type CommandRunner,
} from "../src/index.ts";

const dir = mkdtempSync(join(tmpdir(), "fieldstation-win-dpapi-"));
after(() => rmSync(dir, { recursive: true, force: true }));

/**
 * Deterministic in-memory DPAPI simulator for testing WindowsDpapiSecretStore on any OS.
 * Enforces user-key + per-scope/key entropy authentication and records every invocation's argv.
 */
function createMockDpapiRunner(options: {
  readonly userKey?: string;
  readonly failWithStderr?: string;
} = {}): {
  readonly runner: CommandRunner;
  readonly calls: { readonly command: string; readonly args: readonly string[]; readonly stdin: string }[];
} {
  const userKey = options.userKey ?? "win-user-sid-alice";
  const calls: { readonly command: string; readonly args: readonly string[]; readonly stdin: string }[] = [];

  const runner: CommandRunner = async (command, args, opts = {}) => {
    const stdin = opts.stdin ?? "";
    calls.push({ command, args: [...args], stdin });
    if (options.failWithStderr !== undefined) {
      return { code: 1, stdout: "", stderr: options.failWithStderr };
    }
    const req = JSON.parse(stdin) as { action: string; data: string; entropy: string };
    const dataBuf = Buffer.from(req.data, "base64");
    const entBuf = Buffer.from(req.entropy, "base64");
    if (req.action === "protect") {
      const mac = createHmac("sha256", `${userKey}:${entBuf.toString("hex")}`).update(dataBuf).digest();
      const masked = Buffer.from(dataBuf.map((b, i) => b ^ mac[i % mac.length]!));
      const envelope = Buffer.concat([mac, masked]);
      return { code: 0, stdout: `ok:${envelope.toString("base64")}`, stderr: "" };
    }
    if (req.action === "unprotect") {
      if (dataBuf.length < 32) {
        return { code: 1, stdout: "", stderr: "CryptographicException: Key not valid for use in specified state." };
      }
      const mac = dataBuf.subarray(0, 32);
      const masked = dataBuf.subarray(32);
      const plain = Buffer.from(masked.map((b, i) => b ^ mac[i % mac.length]!));
      const expectedMac = createHmac("sha256", `${userKey}:${entBuf.toString("hex")}`).update(plain).digest();
      if (!mac.equals(expectedMac)) {
        return { code: 1, stdout: "", stderr: "CryptographicException: Key not valid for use in specified state." };
      }
      return { code: 0, stdout: `ok:${plain.toString("base64")}`, stderr: "" };
    }
    return { code: 1, stdout: "", stderr: "Unsupported DPAPI action" };
  };
  return { runner, calls };
}

describe("Windows DPAPI (CurrentUser) secret store and Chromium detection (#42)", () => {
  test("round-trips secrets via stdin only (zero secrets on argv), supports full 128 KB payloads, and enforces entropy & user binding", async () => {
    const baseDir = join(dir, "dpapi-root");
    const mock = createMockDpapiRunner();
    const store = new WindowsDpapiSecretStore("C:\\repo\\.fieldstation", {
      baseDir,
      powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      runner: mock.runner,
    });
    assert.equal(store.backend, "Windows DPAPI (CurrentUser)");

    // 0-byte values round-trip cleanly via ok: marker without false empty-stdout failure
    await store.set("slot:empty", "");
    assert.equal(await store.get("slot:empty"), "");
    await store.delete("slot:empty");
    mock.calls.length = 0;

    // Lowercase drive letter scope (c:\repo) maps to identical scope & entropy as C:\repo
    const lowerScopeStore = new WindowsDpapiSecretStore("c:\\repo\\.fieldstation", {
      baseDir,
      powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      runner: mock.runner,
    });

    const secretSentinel = "SuperSecretStagingToken_9988776655";
    await saveAccessToKeyring(store, "staging-qa", {
      allowedOrigins: ["https://staging.example.com"],
      headers: { "x-vercel-protection-bypass": secretSentinel },
    });

    // Assert zero secrets or raw slot names leaked into PowerShell argv!
    assert.equal(mock.calls.length, 1);
    const argvJoined = mock.calls[0]!.args.join(" ");
    assert.ok(mock.calls[0]!.args.includes("-NoProfile"));
    assert.ok(mock.calls[0]!.args.includes("-NonInteractive"));
    assert.equal(argvJoined.includes(secretSentinel), false, "plaintext secret must never appear in argv");
    assert.equal(argvJoined.includes("staging-qa"), false, "slot name must never appear in argv");
    assert.equal(
      argvJoined.includes(Buffer.from(secretSentinel).toString("base64")),
      false,
      "base64 secret must never appear in argv",
    );

    // On-disk blob must be encrypted (never contain plaintext secret)
    const scopeDirs = readdirSync(baseDir);
    assert.equal(scopeDirs.length, 1);
    const scopePath = join(baseDir, scopeDirs[0]!);
    const blobFiles = readdirSync(scopePath);
    assert.equal(blobFiles.length, 1);
    assert.ok(blobFiles[0]!.endsWith(".dpapi"));
    const onDisk = readFileSync(join(scopePath, blobFiles[0]!), "utf8");
    assert.equal(onDisk.includes(secretSentinel), false, "ciphertext file must not contain plaintext");
    assert.ok(onDisk.startsWith("fieldstation-dpapi/1\n"));

    // Round-trip read succeeds (both C:\ and c:\ normalized scope)
    const loaded = await loadAccessFromKeyring(store, "staging-qa", "https://staging.example.com");
    assert.equal(loaded?.headers?.["x-vercel-protection-bypass"], secretSentinel);
    const loadedLower = await loadAccessFromKeyring(lowerScopeStore, "staging-qa", "https://staging.example.com");
    assert.equal(loadedLower?.headers?.["x-vercel-protection-bypass"], secretSentinel);

    // Full 128 KB payload (far above Windows CredMan's 2,560-byte cap) round-trips cleanly!
    const largeValue = "x".repeat(MAX_KEYRING_PAYLOAD_BYTES);
    await store.set("slot:large-sso", largeValue);
    assert.equal(await store.get("slot:large-sso"), largeValue);

    // Exceeding 128 KB fails closed
    await assert.rejects(
      () => store.set("slot:too-large", "y".repeat(MAX_KEYRING_PAYLOAD_BYTES + 1)),
      /exceeds the 131072-byte limit/,
    );

    // Different Windows user cannot decrypt existing DPAPI blob (fails closed)
    const wrongUserMock = createMockDpapiRunner({ userKey: "win-user-sid-mallory" });
    const wrongUserStore = new WindowsDpapiSecretStore("C:\\repo\\.fieldstation", {
      baseDir,
      powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      runner: wrongUserMock.runner,
    });
    await assert.rejects(
      () => wrongUserStore.get("slot:staging-qa"),
      (e: unknown) => e instanceof SecretStoreError && /refused slot:staging-qa/i.test(e.message),
    );

    // Swapping ciphertext from one slot to another fails per-key entropy authentication!
    const srcBlob = readFileSync(join(scopePath, blobFiles[0]!), "utf8");
    await store.set("slot:other", "other-value");
    const afterBlobFiles = readdirSync(scopePath);
    const otherFile = afterBlobFiles.find((f) => f !== blobFiles[0]! && !f.includes(blobFiles[0]!));
    assert.ok(otherFile);
    writeFileSync(join(scopePath, otherFile!), srcBlob, "utf8");
    await assert.rejects(() => store.get("slot:other"), SecretStoreError);

    // Delete removes the blob and subsequent get returns null
    await store.delete("slot:staging-qa");
    assert.equal(await store.get("slot:staging-qa"), null);
    assert.equal(existsSync(join(scopePath, blobFiles[0]!)), false);
  });

  test("fails closed on corrupted blobs, symlinks, missing LOCALAPPDATA, and respects FIELDSTATION_SECRET_HELPER precedence on win32", async () => {
    const baseDir = join(dir, "dpapi-corrupt");
    const mock = createMockDpapiRunner();
    const store = new WindowsDpapiSecretStore("scope-a", {
      baseDir,
      powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      runner: mock.runner,
    });

    // Seed a valid slot then corrupt its header/body
    await store.set("slot:corrupt", "initial-val");
    const scopeDir = join(baseDir, readdirSync(baseDir)[0]!);
    const blobFile = join(scopeDir, readdirSync(scopeDir)[0]!);

    writeFileSync(blobFile, "not-a-valid-header\nAAAA\n", "utf8");
    await assert.rejects(() => store.get("slot:corrupt"), /corrupted or has an unsupported format/i);

    // Symlink in keyring blob path is refused fail-closed
    const outsideFile = join(dir, "outside.dpapi");
    writeFileSync(outsideFile, "fieldstation-dpapi/1\nAAAA\n", "utf8");
    rmSync(blobFile);
    symlinkSync(outsideFile, blobFile);
    await assert.rejects(() => store.get("slot:corrupt"), /Refusing symlink/);

    // Intermediate %LOCALAPPDATA%\Fieldstation symlink/junction escape is refused fail-closed
    const fakeLocalAppData = join(dir, "fake-localappdata");
    const escapeTarget = join(dir, "escape-target");
    mkdirSync(fakeLocalAppData, { recursive: true });
    mkdirSync(join(escapeTarget, "keyring"), { recursive: true });
    symlinkSync(escapeTarget, join(fakeLocalAppData, "Fieldstation"), process.platform === "win32" ? "junction" : undefined);
    const escapeStore = new WindowsDpapiSecretStore("scope-a", {
      env: { LOCALAPPDATA: fakeLocalAppData },
      powershellPath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      runner: mock.runner,
      platform: process.platform,
    });
    await assert.rejects(() => escapeStore.set("slot:x", "val"), /Refusing symlink/);

    // Missing, relative, drive-relative, or UNC LOCALAPPDATA fails closed on win32
    for (const badLocalAppData of [undefined, "", ".", "\\relative", "\\\\server\\share\\local"]) {
      const badEnvStore = createSecretStore("scope-a", {
        platform: "win32",
        env: badLocalAppData === undefined ? {} : { LOCALAPPDATA: badLocalAppData },
      });
      assert.equal(badEnvStore.backend, "Windows DPAPI (CurrentUser)");
      await assert.rejects(() => badEnvStore.get("slot:x"), /LOCALAPPDATA/);
    }

    // FIELDSTATION_SECRET_HELPER takes precedence over Windows DPAPI with real Windows drive paths (and rejects drive-relative/UNC)
    const helperStore = createSecretStore("scope-a", {
      platform: "win32",
      env: { LOCALAPPDATA: "C:\\Users\\alice\\AppData\\Local", [SECRET_HELPER_ENV_VAR]: "C:\\tools\\my-helper.exe" },
    });
    assert.equal(helperStore.backend, "external helper (my-helper.exe)");
    for (const badHelper of ["\\tools\\helper.exe", "\\\\server\\share\\helper.exe", "relative.exe"]) {
      assert.throws(
        () =>
          createSecretStore("scope-a", {
            platform: "win32",
            env: { [SECRET_HELPER_ENV_VAR]: badHelper },
          }),
        SecretStoreError,
      );
    }

    // Windows Chrome/Edge/Brave discovery via findChromiumExecutable (including quoted PATH entries)
    const chromeWin = findChromiumExecutable(
      undefined,
      { ProgramFiles: "C:\\Program Files" },
      {
        platform: "win32",
        fileExists: (p) => p === "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      },
    );
    assert.equal(chromeWin, "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe");

    const edgeWin = findChromiumExecutable(
      undefined,
      { "ProgramFiles(x86)": "C:\\Program Files (x86)" },
      {
        platform: "win32",
        fileExists: (p) => p === "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
      },
    );
    assert.equal(edgeWin, "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe");

    const quotedPathWin = findChromiumExecutable(
      undefined,
      { Path: '".";"C:\\Custom Browser\\bin\\"' },
      {
        platform: "win32",
        fileExists: (p) => p === "C:\\Custom Browser\\bin\\brave.exe",
      },
    );
    assert.equal(quotedPathWin, "C:\\Custom Browser\\bin\\brave.exe");
  });

  test(
    "live Windows DPAPI (CurrentUser) round-trip via real PowerShell ProtectedData (win32 only)",
    { skip: process.platform !== "win32" },
    async () => {
      const liveBaseDir = join(dir, "dpapi-live-win32");
      const store = new WindowsDpapiSecretStore("C:\\fieldstation-live-dpapi-test", {
        baseDir: liveBaseDir,
      });
      assert.equal(store.backend, "Windows DPAPI (CurrentUser)");

      // 0-byte empty string round-trips cleanly
      await store.set("slot:empty", "");
      assert.equal(await store.get("slot:empty"), "");
      await store.delete("slot:empty");
      assert.equal(await store.get("slot:empty"), null);

      // Realistic staging access payload round-trips cleanly and stays opaque on disk
      const liveSecret = "LiveWinDpapiSecret_2027_01_01_XYZ";
      await saveAccessToKeyring(store, "live-staging", {
        allowedOrigins: ["https://staging.example.com"],
        headers: { "x-preview-token": liveSecret },
      });
      const scopeDirs = readdirSync(liveBaseDir);
      assert.equal(scopeDirs.length, 1);
      const scopePath = join(liveBaseDir, scopeDirs[0]!);
      const blobFiles = readdirSync(scopePath);
      assert.equal(blobFiles.length, 1);
      const cipherText = readFileSync(join(scopePath, blobFiles[0]!), "utf8");
      assert.ok(cipherText.startsWith("fieldstation-dpapi/1\n"));
      assert.equal(cipherText.includes(liveSecret), false, "ciphertext on disk must not expose plaintext");

      const loaded = await loadAccessFromKeyring(store, "live-staging", "https://staging.example.com");
      assert.equal(loaded?.headers?.["x-preview-token"], liveSecret);

      // Large 64 KB payload (far above Windows CredMan's 2,560-byte cap) round-trips cleanly
      const largePayload = "k".repeat(65_536);
      await store.set("slot:large-live", largePayload);
      assert.equal(await store.get("slot:large-live"), largePayload);

      // Cross-slot ciphertext swap fails per-key DPAPI entropy authentication
      await store.set("slot:other-live", "other-secret");
      const otherBlobName = readdirSync(scopePath).find((f) => f !== blobFiles[0]! && f.endsWith(".dpapi"));
      assert.ok(otherBlobName);
      writeFileSync(join(scopePath, otherBlobName!), cipherText, "utf8");
      await assert.rejects(() => store.get("slot:other-live"), SecretStoreError);

      // Clean deletion removes on-disk ciphertext
      await store.delete("slot:live-staging");
      assert.equal(await store.get("slot:live-staging"), null);
      await store.delete("slot:large-live");
      await store.delete("slot:other-live");
    },
  );
});
