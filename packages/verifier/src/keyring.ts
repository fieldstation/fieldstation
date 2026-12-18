// OS keyring secret storage (lifted from legacy store/secrets.ts).
//
// Secrets (basic auth, custom auth headers, session cookies) are kept exclusively
// in the OS secret store — never in `.fieldstation.json`, ledgers, or bundles:
// - macOS: `/usr/bin/security -i` with base64-encoded values piped over stdin (never argv).
// - Linux: `secret-tool` (libsecret) with values piped over stdin (never argv).
// - Tests / ephemeral runs: `MemorySecretStore` or injectable `CommandRunner`.

import { spawn } from "node:child_process";
import { countHiddenCredentials, normalizeOrigin, type AccessSettings } from "./harness/access.ts";

const SLOT_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const KEYCHAIN_NOT_FOUND = 44;
const KEYRING_TIMEOUT_MS = 15_000;

export class SecretStoreError extends Error {
  readonly hint: string | undefined;
  constructor(message: string, hint?: string) {
    super(message);
    this.name = "SecretStoreError";
    this.hint = hint;
  }
}

export interface SecretStore {
  readonly backend: string;
  set(key: string, value: string): Promise<void>;
  get(key: string): Promise<string | null>;
  delete(key: string): Promise<void>;
}

export interface CommandResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type CommandRunner = (
  command: string,
  args: readonly string[],
  options?: { readonly stdin?: string },
) => Promise<CommandResult>;

function defaultRunner(
  command: string,
  args: readonly string[],
  options: { readonly stdin?: string } = {},
): Promise<CommandResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: process.env,
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      reject(new SecretStoreError(`Keyring command ${command} timed out after ${KEYRING_TIMEOUT_MS}ms`));
    }, KEYRING_TIMEOUT_MS);
    child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ code: code ?? 1, stdout, stderr });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(options.stdin ?? "");
  });
}

function firstLine(text: string): string {
  return text.trim().split("\n")[0] || "no reason given";
}

function quoteSecurityField(field: string): string {
  if (/[\x00-\x1f\x7f"\\]/.test(field)) {
    throw new SecretStoreError(
      `${JSON.stringify(field)} contains a quote, backslash, or control character, which Keychain items cannot use`,
    );
  }
  return `"${field}"`;
}

/** macOS Keychain via `/usr/bin/security -i` (secrets piped via stdin, base64-encoded). */
export class KeychainSecretStore implements SecretStore {
  readonly backend = "macOS Keychain";
  readonly #service: string;
  readonly #run: CommandRunner;

  constructor(scope: string, runner: CommandRunner = defaultRunner) {
    this.#service = `Fieldstation (${scope})`;
    this.#run = runner;
  }

  async set(key: string, value: string): Promise<void> {
    const encoded = Buffer.from(value, "utf8").toString("base64");
    const cmd = `add-generic-password -U -s ${quoteSecurityField(this.#service)} -a ${quoteSecurityField(key)} -l ${quoteSecurityField(`Fieldstation: ${key}`)} -w ${quoteSecurityField(encoded)}\n`;
    const { code, stderr } = await this.#run("/usr/bin/security", ["-i"], { stdin: cmd });
    if (code !== 0) {
      throw new SecretStoreError(
        `macOS Keychain refused storing ${key} (${firstLine(stderr)})`,
        "Unlock your login keychain and try again.",
      );
    }
  }

  async get(key: string): Promise<string | null> {
    const { code, stdout, stderr } = await this.#run("/usr/bin/security", [
      "find-generic-password",
      "-s",
      this.#service,
      "-a",
      key,
      "-w",
    ]);
    if (code === KEYCHAIN_NOT_FOUND) return null;
    if (code !== 0) {
      throw new SecretStoreError(
        `macOS Keychain refused reading ${key} (${firstLine(stderr)})`,
        "Unlock your login keychain and try again.",
      );
    }
    return Buffer.from(stdout.trim(), "base64").toString("utf8");
  }

  async delete(key: string): Promise<void> {
    const { code, stderr } = await this.#run("/usr/bin/security", [
      "delete-generic-password",
      "-s",
      this.#service,
      "-a",
      key,
    ]);
    if (code !== 0 && code !== KEYCHAIN_NOT_FOUND) {
      throw new SecretStoreError(
        `macOS Keychain refused deleting ${key} (${firstLine(stderr)})`,
      );
    }
  }
}

/** Linux Secret Service via `secret-tool` (libsecret; secrets piped over stdin). */
export class LibsecretStore implements SecretStore {
  readonly backend: string;
  readonly #scope: string;
  readonly #tool: string;
  readonly #run: CommandRunner;

  constructor(
    scope: string,
    tool = "secret-tool",
    runner: CommandRunner = defaultRunner,
  ) {
    this.#scope = scope;
    this.#tool = tool;
    this.#run = runner;
    this.backend = tool === "secret-tool" ? "Linux libsecret (secret-tool)" : `secret-tool (${tool})`;
  }

  #attrs(key: string): string[] {
    return ["fieldstation-scope", this.#scope, "fieldstation-key", key];
  }

  async set(key: string, value: string): Promise<void> {
    const { code, stderr } = await this.#exec(
      ["store", `--label=Fieldstation: ${key}`, "--", ...this.#attrs(key)],
      value,
    );
    if (code !== 0) {
      throw new SecretStoreError(
        `secret-tool refused storing ${key} (${firstLine(stderr)})`,
        "Start or unlock GNOME Keyring or KWallet and try again.",
      );
    }
  }

  async get(key: string): Promise<string | null> {
    const { code, stdout, stderr } = await this.#exec(["lookup", "--", ...this.#attrs(key)]);
    if (code === 1 && stderr.trim() === "") return null;
    if (code !== 0) {
      throw new SecretStoreError(
        `secret-tool refused reading ${key} (${firstLine(stderr)})`,
        "Start or unlock GNOME Keyring or KWallet and try again.",
      );
    }
    return stdout;
  }

  async delete(key: string): Promise<void> {
    const { code, stderr } = await this.#exec(["clear", "--", ...this.#attrs(key)]);
    if (code !== 0 && !(code === 1 && stderr.trim() === "")) {
      throw new SecretStoreError(
        `secret-tool refused deleting ${key} (${firstLine(stderr)})`,
      );
    }
  }

  async #exec(args: readonly string[], stdin?: string): Promise<CommandResult> {
    try {
      return await this.#run(this.#tool, args, stdin === undefined ? {} : { stdin });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new SecretStoreError(
          `${this.#tool} is not installed`,
          "Install libsecret-tools (Debian/Ubuntu) or libsecret (Fedora) and try again.",
        );
      }
      throw err;
    }
  }
}

/** Unsupported platform store: fails closed without writing plaintext to disk. */
class UnsupportedSecretStore implements SecretStore {
  readonly backend: string;
  readonly #platform: string;

  constructor(platform: string) {
    this.#platform = platform;
    this.backend = `unsupported (${platform})`;
  }

  #refuse(): never {
    throw new SecretStoreError(
      `Fieldstation has no OS keyring adapter for platform ${this.#platform}`,
      "Secrets are kept only in macOS Keychain or Linux libsecret (never written to plaintext config).",
    );
  }

  async set(): Promise<void> {
    this.#refuse();
  }
  async get(): Promise<string | null> {
    this.#refuse();
  }
  async delete(): Promise<void> {
    this.#refuse();
  }
}

/** In-memory secret store for deterministic unit/integration tests. */
export class MemorySecretStore implements SecretStore {
  readonly backend = "memory";
  readonly #values = new Map<string, string>();

  async set(key: string, value: string): Promise<void> {
    this.#values.set(key, value);
  }

  async get(key: string): Promise<string | null> {
    return this.#values.get(key) ?? null;
  }

  async delete(key: string): Promise<void> {
    this.#values.delete(key);
  }
}

/** Selects the appropriate OS keyring backend for the current platform. */
export function createSecretStore(
  scope: string,
  options: {
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly platform?: string;
    readonly runner?: CommandRunner;
  } = {},
): SecretStore {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  if (platform === "darwin") {
    return new KeychainSecretStore(scope, options.runner);
  }
  if (platform === "linux") {
    const customTool = env.FIELDSTATION_SECRET_TOOL?.trim();
    const tool = customTool && customTool.startsWith("/") ? customTool : "secret-tool";
    return new LibsecretStore(scope, tool, options.runner);
  }
  return new UnsupportedSecretStore(platform);
}

export function validateCredentialSlotName(slot: string): string {
  if (!SLOT_NAME_PATTERN.test(slot)) {
    throw new SecretStoreError(
      `Invalid credential slot ${JSON.stringify(slot)}: expected letters, digits, '.', '_', or '-' (max 64 chars)`,
    );
  }
  return slot;
}

/** Optional origin-bound access settings stored in the OS keyring. */
export interface KeyringAccessSettings extends AccessSettings {
  readonly allowedOrigins?: readonly string[];
}

/** Non-secret metadata summary for an OS keyring credential slot. */
export interface KeyringSlotSummary {
  readonly slot: string;
  readonly backend: string;
  readonly allowedOrigins: readonly string[] | null;
  readonly hasBasicAuth: boolean;
  readonly headerNames: readonly string[];
  readonly cookieCount: number;
  readonly hiddenCredentialCount: number;
}

/** Validates untrusted `KeyringAccessSettings` before storing in OS keyring. */
export function validateKeyringAccessSettings(raw: unknown): KeyringAccessSettings {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new SecretStoreError("Credential payload must be a JSON object");
  }
  const rec = raw as Record<string, unknown>;
  const allowedKeys = new Set(["basicAuth", "headers", "cookies", "allowedOrigins"]);
  for (const k of Object.keys(rec)) {
    if (!allowedKeys.has(k)) {
      throw new SecretStoreError(`Unknown credential field ${JSON.stringify(k)}`);
    }
  }

  let basicAuth: AccessSettings["basicAuth"];
  if (rec.basicAuth !== undefined) {
    if (typeof rec.basicAuth !== "object" || rec.basicAuth === null || Array.isArray(rec.basicAuth)) {
      throw new SecretStoreError("basicAuth must be an object with username and password");
    }
    const ba = rec.basicAuth as Record<string, unknown>;
    if (typeof ba.username !== "string" || ba.username === "" || typeof ba.password !== "string" || ba.password === "") {
      throw new SecretStoreError("basicAuth requires non-empty username and password strings");
    }
    basicAuth = { username: ba.username, password: ba.password };
  }

  let headers: Record<string, string> | undefined;
  if (rec.headers !== undefined) {
    if (typeof rec.headers !== "object" || rec.headers === null || Array.isArray(rec.headers)) {
      throw new SecretStoreError("headers must be a string-to-string object");
    }
    headers = {};
    for (const [k, v] of Object.entries(rec.headers as Record<string, unknown>)) {
      if (k.trim() === "" || typeof v !== "string" || v === "") {
        throw new SecretStoreError(`Header ${JSON.stringify(k)} must map to a non-empty string`);
      }
      if (/[\r\n]/.test(k) || /[\r\n]/.test(v)) {
        throw new SecretStoreError(`Header ${JSON.stringify(k)} must not contain line breaks`);
      }
      headers[k] = v;
    }
  }

  let allowedOrigins: string[] | undefined;
  if (rec.allowedOrigins !== undefined) {
    if (!Array.isArray(rec.allowedOrigins) || !rec.allowedOrigins.every((x) => typeof x === "string")) {
      throw new SecretStoreError("allowedOrigins must be an array of http(s) origin URLs");
    }
    if (rec.allowedOrigins.length === 0) {
      throw new SecretStoreError(
        "allowedOrigins cannot be empty (omit allowedOrigins only if intentionally unrestricted, or specify at least one http(s) origin)",
      );
    }
    allowedOrigins = [];
    for (const rawOrigin of rec.allowedOrigins) {
      let parsedOrigin: URL;
      try {
        parsedOrigin = new URL(rawOrigin);
      } catch {
        throw new SecretStoreError("Invalid allowedOrigin entry: expected http:// or https:// URL");
      }
      if (parsedOrigin.protocol !== "http:" && parsedOrigin.protocol !== "https:") {
        throw new SecretStoreError("Invalid allowedOrigin entry: expected http:// or https:// URL");
      }
      if (parsedOrigin.username !== "" || parsedOrigin.password !== "") {
        throw new SecretStoreError("allowedOrigins must not contain embedded URL credentials");
      }
      const norm = parsedOrigin.origin;
      if (!allowedOrigins.includes(norm)) allowedOrigins.push(norm);
    }
  }

  let cookies: AccessSettings["cookies"];
  if (rec.cookies !== undefined) {
    if (!Array.isArray(rec.cookies)) {
      throw new SecretStoreError("cookies must be an array");
    }
    const validatedCookies: NonNullable<AccessSettings["cookies"]>[number][] = [];
    const allowedSet = allowedOrigins !== undefined && allowedOrigins.length > 0 ? new Set(allowedOrigins) : null;
    for (const item of rec.cookies) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        throw new SecretStoreError("Each cookie entry must be an object");
      }
      const c = item as Record<string, unknown>;
      if (typeof c.name !== "string" || c.name === "" || typeof c.value !== "string" || c.value === "") {
        throw new SecretStoreError("Each cookie requires non-empty name and value strings");
      }
      if (typeof c.url !== "string" || normalizeOrigin(c.url) === "null") {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} requires a valid http(s) url`);
      }
      const parsedCookieUrl = new URL(c.url);
      if (parsedCookieUrl.username !== "" || parsedCookieUrl.password !== "" || parsedCookieUrl.search !== "" || parsedCookieUrl.hash !== "") {
        throw new SecretStoreError(
          `Cookie ${JSON.stringify(c.name)} url must not contain embedded credentials, query strings, or hash fragments`,
        );
      }
      if (allowedSet !== null && !allowedSet.has(parsedCookieUrl.origin)) {
        throw new SecretStoreError(
          `Cookie ${JSON.stringify(c.name)} origin ${parsedCookieUrl.origin} is not in allowedOrigins`,
        );
      }
      if (c.sameSite !== undefined && c.sameSite !== "Strict" && c.sameSite !== "Lax" && c.sameSite !== "None") {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} has invalid sameSite`);
      }
      validatedCookies.push({
        name: c.name,
        value: c.value,
        url: c.url,
        ...(typeof c.httpOnly === "boolean" ? { httpOnly: c.httpOnly } : {}),
        ...(typeof c.secure === "boolean" ? { secure: c.secure } : {}),
        ...(c.sameSite !== undefined ? { sameSite: c.sameSite } : {}),
      });
    }
    cookies = validatedCookies;
  }

  if (
    basicAuth === undefined &&
    (headers === undefined || Object.keys(headers).length === 0) &&
    (cookies === undefined || cookies.length === 0)
  ) {
    throw new SecretStoreError("Credential payload must include at least one of basicAuth, headers, or cookies");
  }

  return {
    ...(basicAuth !== undefined ? { basicAuth } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(cookies !== undefined ? { cookies } : {}),
    ...(allowedOrigins !== undefined && allowedOrigins.length > 0 ? { allowedOrigins } : {}),
  };
}

/** Saves per-profile/origin `AccessSettings` into the OS keyring under `slot:<name>`. */
export async function saveAccessToKeyring(
  store: SecretStore,
  slot: string,
  access: KeyringAccessSettings,
): Promise<void> {
  const safe = validateCredentialSlotName(slot);
  const validated = validateKeyringAccessSettings(access);
  await store.set(`slot:${safe}`, JSON.stringify(validated));
}

/** Removes a credential slot from the OS keyring. */
export async function deleteAccessFromKeyring(store: SecretStore, slot: string): Promise<void> {
  const safe = validateCredentialSlotName(slot);
  await store.delete(`slot:${safe}`);
}

/**
 * Inspects a stored keyring slot and returns non-secret metadata only (or null if absent).
 * Enforces `expectedOrigin` binding if provided.
 */
export async function inspectAccessInKeyring(
  store: SecretStore,
  slot: string,
  expectedOrigin?: string,
): Promise<KeyringSlotSummary | null> {
  const safe = validateCredentialSlotName(slot);
  const raw = await store.get(`slot:${safe}`);
  if (raw === null) return null;
  const loaded = parseKeyringSlotPayload(safe, raw, expectedOrigin);
  return {
    slot: safe,
    backend: store.backend,
    allowedOrigins: loaded.allowedOrigins,
    hasBasicAuth: loaded.access.basicAuth !== undefined,
    headerNames: Object.keys(loaded.access.headers ?? {}).sort(),
    cookieCount: loaded.access.cookies?.length ?? 0,
    hiddenCredentialCount: countHiddenCredentials(loaded.access),
  };
}

function parseKeyringSlotPayload(
  safeSlot: string,
  raw: string,
  expectedOrigins?: string | readonly string[],
): { readonly access: AccessSettings; readonly allowedOrigins: readonly string[] | null } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new SecretStoreError(`Keyring slot ${safeSlot} does not hold valid JSON access settings`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new SecretStoreError(`Keyring slot ${safeSlot} must hold a JSON object`);
  }
  const rec = parsed as Record<string, unknown>;
  let allowedOrigins: readonly string[] | null = null;
  if (rec.allowedOrigins !== undefined) {
    if (!Array.isArray(rec.allowedOrigins) || !rec.allowedOrigins.every((x) => typeof x === "string")) {
      throw new SecretStoreError(`Keyring slot ${safeSlot} has invalid allowedOrigins`);
    }
    allowedOrigins = rec.allowedOrigins.map(normalizeOrigin).filter((o) => o !== "null");
    if (allowedOrigins.length === 0) {
      throw new SecretStoreError(`Keyring slot ${safeSlot} has empty allowedOrigins`);
    }
    if (expectedOrigins !== undefined) {
      const targets = typeof expectedOrigins === "string" ? [expectedOrigins] : expectedOrigins;
      const allowed = new Set(allowedOrigins);
      for (const rawTarget of targets) {
        const target = normalizeOrigin(rawTarget);
        if (target === "null" || !allowed.has(target)) {
          throw new SecretStoreError(
            `Keyring slot ${safeSlot} is bound to ${allowedOrigins.join(", ")} and cannot be used for ${target}`,
          );
        }
      }
    }
  }
  const { allowedOrigins: _origins, ...access } = rec;
  return { access: access as AccessSettings, allowedOrigins };
}

/**
 * Loads per-profile `AccessSettings` from the OS keyring under `slot:<name>`, or null if absent.
 * When `expectedOrigins` is passed and the stored slot binds `allowedOrigins`, refuses any mismatch.
 */
export async function loadAccessFromKeyring(
  store: SecretStore,
  slot: string,
  expectedOrigins?: string | readonly string[],
): Promise<AccessSettings | null> {
  const safe = validateCredentialSlotName(slot);
  const raw = await store.get(`slot:${safe}`);
  if (raw === null) return null;
  return parseKeyringSlotPayload(safe, raw, expectedOrigins).access;
}
